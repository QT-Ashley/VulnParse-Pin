# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley
"""Four-pillar test suite for VulnParse-Pin v2.2 public benchmark and per-source reports.

Covers:
  - Pillar 1: Ergonomics, CLI truthfulness of fenced `vpp` commands via `build_parser()`,
    miniature end-to-end execution of `benchmarks/bench_per_source.py`, and report
    regeneration via `scripts/generate_v22_validation_reports.py`.
  - Pillar 2: Boundary, POSIX `0o644` mode, strict JSON, balanced Markdown fences,
    relative link integrity, `.gitignore`, and `scripts/check_release_drift.py` tracking.
  - Pillar 3: Cross-artifact numerical parity across `accuracy_scorecard.json`,
    `sanitized_v22_benchmark_summary.json`, and all 5 Markdown reports.
  - Pillar 4: Adversarial sanitization (RFC 1918, loopback, link-local, private lab markers,
    host paths, raw/HTML-escaped/URL-encoded XSS), `HTMLParser(convert_charrefs=False)`
    zero-script verification, and fail-closed rejection in `verify_generated_report_bundle`.
"""

from __future__ import annotations

import ast
import copy
import html
from html.parser import HTMLParser
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import urllib.parse
from typing import Any, Dict, List, Set, Tuple

import pytest

from vulnparse_pin import __version__
from vulnparse_pin.cli.args import SUBCOMMANDS, build_parser, get_args
from vulnparse_pin.storage.db import open_for_write_non_pfh

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_PER_SOURCE_PATH = REPO_ROOT / "benchmarks" / "bench_per_source.py"
GENERATOR_SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_v22_validation_reports.py"
DRIFT_SCRIPT_PATH = REPO_ROOT / "scripts" / "check_release_drift.py"
SCORECARD_PATH = REPO_ROOT / "benchmarks" / "accuracy" / "accuracy_scorecard.json"
SHOWCASE_SUMMARY_PATH = REPO_ROOT / "examples" / "validation-reports" / "sanitized_metrics_summary.json"
REPORTS_DIR = REPO_ROOT / "examples" / "v22-accuracy-and-scale-reports"
SUMMARY_JSON_PATH = REPORTS_DIR / "sanitized_v22_benchmark_summary.json"

_EXPECTED_FINDING_STREAMS: Tuple[str, ...] = (
    "nessus-xml",
    "nessus-csv",
    "openvas-xml",
    "qualys-xml",
    "qualys-csv",
    "nmap-xml",
    "sarif-2.1.0",
    "nuclei-jsonl",
    "ocsf-2002-json",
    "ocsf-mixed-jsonl",
    "ocsf-mixed-jsonl-gz",
)

_EXPECTED_CMDB_SOURCES: Tuple[str, ...] = (
    "netbox-json",
    "netbox-csv",
    "aws-ec2",
    "gcp-compute",
    "azure-vm",
    "servicenow-json",
    "qualys-asset-xml",
    "qualys-asset-json",
    "crowdstrike-hosts-json",
    "csv",
    "nmap-xml",
)

_EXPECTED_TRACKED_V22_FILES: Tuple[str, ...] = (
    "benchmarks/bench_per_source.py",
    "scripts/generate_v22_validation_reports.py",
    "examples/v22-accuracy-and-scale-reports/README.md",
    "examples/v22-accuracy-and-scale-reports/accuracy_validation_report.md",
    "examples/v22-accuracy-and-scale-reports/per_source_benchmark_report.md",
    "examples/v22-accuracy-and-scale-reports/operational_closed_loop_simulation_report.md",
    "examples/v22-accuracy-and-scale-reports/lifecycle_scaling_benchmark_report.md",
    "examples/v22-accuracy-and-scale-reports/sanitized_v22_benchmark_summary.json",
)

_FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n([\s\S]*?)```")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


def _load_module_from_path(module_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None, f"Failed to load spec for {path}"
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


GEN = _load_module_from_path("vpp_generate_v22_validation_reports", GENERATOR_SCRIPT_PATH)
DRIFT = _load_module_from_path("vpp_check_release_drift", DRIFT_SCRIPT_PATH)


def _reject_non_finite_json(constant: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {constant!r}")


def _read_strict_json(path: Path) -> Dict[str, Any]:
    parsed = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_non_finite_json)
    assert isinstance(parsed, dict), f"Expected top-level JSON object in {path}"
    return parsed


class _ScriptTagDetector(HTMLParser):
    """Fail-closed HTMLParser(convert_charrefs=False) verifying zero raw <script> tags."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.script_tags: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Any]]) -> None:
        if tag.lower() == "script":
            self.script_tags.append(f"start:{tag}")

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Any]]) -> None:
        if tag.lower() == "script":
            self.script_tags.append(f"startend:{tag}")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self.script_tags.append(f"end:{tag}")


def _assert_zero_raw_script_tags(text: str, *, label: str) -> None:
    for layer_name, candidate in (
        ("raw", text),
        ("html_unescaped", html.unescape(text)),
        ("url_unquoted", urllib.parse.unquote(text)),
    ):
        parser = _ScriptTagDetector()
        parser.feed(candidate)
        parser.close()
        assert parser.script_tags == [], (
            f"[{label}] Raw <script> tag detected in {layer_name} layer: {parser.script_tags}"
        )


def _extract_fenced_commands(md_text: str) -> Tuple[List[List[str]], List[List[str]]]:
    """Return (vpp_argvs, python_script_argvs) extracted from fenced code blocks."""
    vpp_cmds: List[List[str]] = []
    py_cmds: List[List[str]] = []
    for block in _FENCED_BLOCK_RE.findall(md_text):
        joined = re.sub(r"\\\r?\n", " ", block)
        for raw_line in joined.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            for seg in re.split(r"\s*(?:&&|\|\||;|\|)\s*", line):
                seg = seg.strip()
                if not seg:
                    continue
                toks = shlex.split(seg, comments=True)
                while toks and _ENV_ASSIGN_RE.match(toks[0]):
                    toks.pop(0)
                if not toks:
                    continue
                if toks[0] in ("vpp", "vulnparse-pin"):
                    if len(toks) >= 2 and toks[1] not in ("--version", "-v", "--help", "-h"):
                        vpp_cmds.append(toks[1:])
                elif toks[0] in ("python", "python3") and len(toks) >= 2 and not toks[1].startswith("-"):
                    py_cmds.append(toks[1:])
    return vpp_cmds, py_cmds


def _materialize_placeholder_path(sandbox_dir: Path, raw_path: str, *, as_dir: bool) -> None:
    cleaned = raw_path.strip()
    if not cleaned or cleaned.startswith(("/", "~")) or "://" in cleaned:
        return
    rel = Path(cleaned)
    if rel.is_absolute() or ".." in rel.parts:
        return
    target = sandbox_dir / rel
    if as_dir:
        target.mkdir(parents=True, exist_ok=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("", encoding="utf-8")


def _prepare_cli_sandbox_for_argv(
    argv: List[str],
    subparsers_map: Dict[str, Any],
    sandbox_dir: Path,
) -> None:
    """Create relative placeholder files/dirs required by argparse path validators."""
    subcommand = argv[0]
    subparser = subparsers_map[subcommand]
    value_flags: Set[str] = set()
    for action in subparser._actions:
        if action.option_strings and action.nargs != 0:
            value_flags.update(action.option_strings)

    file_flags = {"--file", "-f", "--nmap", "--nmap-ctx", "-nmap"}
    file_or_dir_flags = {"--assets", "--decisions", "--template-dir"}

    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--":
            break
        if tok.startswith("-"):
            if "=" in tok:
                flag_name, flag_val = tok.split("=", 1)
                if flag_name in file_flags:
                    _materialize_placeholder_path(sandbox_dir, flag_val, as_dir=False)
                elif flag_name in file_or_dir_flags:
                    is_dir = flag_val.endswith("/") or Path(flag_val).name.endswith(".d")
                    _materialize_placeholder_path(sandbox_dir, flag_val, as_dir=is_dir)
                idx += 1
                continue
            if tok in value_flags and idx + 1 < len(argv):
                flag_val = argv[idx + 1]
                if tok in file_flags:
                    _materialize_placeholder_path(sandbox_dir, flag_val, as_dir=False)
                elif tok in file_or_dir_flags:
                    is_dir = flag_val.endswith("/") or Path(flag_val).name.endswith(".d")
                    _materialize_placeholder_path(sandbox_dir, flag_val, as_dir=is_dir)
                idx += 2
                continue
            idx += 1
            continue
        if subcommand in ("scan", "verify"):
            _materialize_placeholder_path(sandbox_dir, tok, as_dir=False)
        idx += 1


def _copy_clean_report_bundle(dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    for fname in GEN.REPORT_FILENAMES:
        src = REPORTS_DIR / fname
        dst = dest_dir / fname
        shutil.copyfile(src, dst)
        if os.name != "nt":
            os.chmod(dst, 0o644)
    return dest_dir


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics, CLI Truthfulness & End-to-End Miniature Execution
# ---------------------------------------------------------------------------


def test_pillar1_fenced_vpp_commands_parse_through_build_parser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every fenced `vpp ...` command across all 5 v2.2 reports parses cleanly through build_parser()."""
    parser, subparsers_map = build_parser()
    flag_catalog: Dict[str, Set[str]] = {}
    for sub_name, sub_p in subparsers_map.items():
        opts: Set[str] = set()
        for action in sub_p._actions:
            opts.update(action.option_strings)
        flag_catalog[sub_name] = opts

    parsed_vpp_cmds: List[Tuple[str, List[str]]] = []
    checked_py_scripts: List[Tuple[str, str]] = []

    for fname in GEN.MARKDOWN_REPORT_FILENAMES:
        md_path = REPORTS_DIR / fname
        vpp_cmds, py_cmds = _extract_fenced_commands(md_path.read_text(encoding="utf-8"))
        for py_argv in py_cmds:
            script_rel = py_argv[0]
            assert (REPO_ROOT / script_rel).is_file(), (
                f"Fenced python3 command in {fname} references missing script: {script_rel!r}"
            )
            checked_py_scripts.append((fname, script_rel))

        for cmd_idx, argv in enumerate(vpp_cmds):
            subcommand = argv[0]
            assert subcommand in SUBCOMMANDS, (
                f"Unknown vpp subcommand {subcommand!r} in {fname}: {argv}"
            )
            valid_flags = flag_catalog[subcommand]
            for tok in argv[1:]:
                if tok == "--" or not tok.startswith("-"):
                    continue
                flag_name = tok.split("=", 1)[0]
                assert flag_name in valid_flags, (
                    f"Unknown flag {flag_name!r} for subcommand {subcommand!r} in {fname}: {argv}"
                )

            cmd_sandbox = tmp_path / f"cli_{fname.replace('.', '_')}_{cmd_idx}"
            cmd_sandbox.mkdir(parents=True, exist_ok=True)
            _prepare_cli_sandbox_for_argv(argv, subparsers_map, cmd_sandbox)
            monkeypatch.chdir(cmd_sandbox)

            ns = parser.parse_args(argv)
            assert ns.command == subcommand, f"build_parser() mismatch for {argv} in {fname}"

            validated = get_args(argv)
            assert validated.command == subcommand, f"get_args() validation mismatch for {argv} in {fname}"
            parsed_vpp_cmds.append((fname, argv))

    assert len(parsed_vpp_cmds) >= 6, (
        f"Expected at least 6 fenced vpp commands across v2.2 reports, found {len(parsed_vpp_cmds)}"
    )
    exercised_subcommands = {argv[0] for _, argv in parsed_vpp_cmds}
    assert {"ml", "assets", "scan", "export", "diff"}.issubset(exercised_subcommands)
    assert len(checked_py_scripts) >= 4


def test_pillar1_bench_per_source_miniature_end_to_end_and_report_regeneration(
    tmp_path: Path,
) -> None:
    """Run bench_per_source.py end-to-end at miniature scale and regenerate verified 0o644 reports."""
    bench_mod = _load_module_from_path("vpp_bench_per_source", BENCH_PER_SOURCE_PATH)

    # Fail-closed input validation on invalid row counts
    with pytest.raises(ValueError, match="positive integer"):
        bench_mod.run_per_source_benchmarks(rows_per_source=0)
    with pytest.raises(ValueError, match="positive integer"):
        bench_mod.run_per_source_benchmarks(cmdb_records=True)

    tmp_json = tmp_path / "mini_per_source.json"
    tmp_md = tmp_path / "mini_per_source.md"
    exit_code = bench_mod.main(
        [
            "--rows-per-source",
            "30",
            "--cmdb-records",
            "20",
            "--vex-statements",
            "20",
            "--gitops-fragments",
            "10",
            "--intel-records",
            "50",
            "--json-out",
            str(tmp_json),
            "--markdown-out",
            str(tmp_md),
        ]
    )
    assert exit_code == 0

    for out_file in (tmp_json, tmp_md):
        assert out_file.is_file(), f"Missing benchmark output file: {out_file}"
        st = os.lstat(out_file)
        assert not stat.S_ISLNK(st.st_mode), f"Unexpected symlink output: {out_file}"
        if os.name != "nt":
            assert stat.S_IMODE(st.st_mode) == 0o644, (
                f"Expected 0o644 on {out_file.name}, got {oct(stat.S_IMODE(st.st_mode))}"
            )

    raw_json_text = tmp_json.read_text(encoding="utf-8")
    raw_md_text = tmp_md.read_text(encoding="utf-8")
    payload = json.loads(raw_json_text, parse_constant=_reject_non_finite_json)
    assert isinstance(payload, dict)

    GEN.assert_zero_sensitive_markers(raw_json_text, label="mini_per_source.json")
    GEN.assert_zero_sensitive_markers(raw_md_text, label="mini_per_source.md")
    GEN.assert_balanced_markdown_fences(raw_md_text, label="mini_per_source.md")

    env = payload["environment"]
    assert env["vpp_version"] == __version__
    assert env["rows_per_source"] == 30
    assert env["cmdb_records"] == 20

    # 1. All 11 finding streams across 9 formats
    finding_sources = payload["finding_sources"]
    assert [row["source_id"] for row in finding_sources] == list(_EXPECTED_FINDING_STREAMS)
    for row in finding_sources:
        assert row["format_matched"] is True, f"Format mismatch for {row['source_id']}"
        assert row["extraction_completeness"] == 1.0, f"Incomplete extraction for {row['source_id']}"
        assert row["raw_findings_ingested"] == 30, f"Row count mismatch for {row['source_id']}"
        assert row["raw_findings_expected"] == 30
        assert float(row["findings_per_sec"]) > 0.0
        assert int(row["input_bytes"]) > 0
        assert int(row["correlated_assets"]) > 0

    # 2. Cross-scanner + Cloud OCSF 9-format fusion
    fusion = payload["cross_scanner_fusion"]
    assert fusion["formats_fused"] == 9
    assert fusion["false_merges"] == 0
    assert fusion["false_merge_rate"] == 0.0
    assert fusion["cloud_assets_correlated"] == 3
    assert fusion["cloud_correlation_accuracy"] == 1.0
    assert fusion["checkpoint_wal_bytes_after"] == 0
    assert fusion["duplicates_collapsed"] == fusion["raw_findings_total"] - fusion["unique_findings"]
    assert float(fusion["dedup_compression_pct"]) > 50.0

    # 3. All 4 governance & threat-intel overlays
    overlays = payload["governance_and_intel_overlays"]
    assert set(overlays.keys()) == {
        "openvex-0.2.0",
        "cyclonedx-vex-1.5",
        "gitops-overlays",
        "vulncheck-euvd-sqlite",
    }
    assert overlays["openvex-0.2.0"]["statements_count"] == 20
    assert overlays["openvex-0.2.0"]["conflict_overrides_verified"] is True
    assert float(overlays["openvex-0.2.0"]["statements_per_sec"]) > 0.0

    assert overlays["cyclonedx-vex-1.5"]["statements_count"] == 20
    assert float(overlays["cyclonedx-vex-1.5"]["statements_per_sec"]) > 0.0

    assert overlays["gitops-overlays"]["fragments_count"] == 10
    assert overlays["gitops-overlays"]["rules_and_decisions_loaded"] == 20
    assert overlays["gitops-overlays"]["conflict_detection_verified"] is True
    assert float(overlays["gitops-overlays"]["fragments_per_sec"]) > 0.0

    assert overlays["vulncheck-euvd-sqlite"]["records_count"] == 50
    assert overlays["vulncheck-euvd-sqlite"]["hmac_verified"] is True
    assert float(overlays["vulncheck-euvd-sqlite"]["lookups_per_sec"]) > 0.0

    # 4. All 11 CMDB & cloud inventory compilers
    cmdb_compilers = payload["cmdb_compilers"]
    assert [row["source"] for row in cmdb_compilers] == list(_EXPECTED_CMDB_SOURCES)
    for row in cmdb_compilers:
        assert row["auto_detect_matched"] is True, f"Auto-detect failed for {row['source']}"
        assert row["auto_detected_source"] == row["source"]
        assert row["schema_valid"] is True, f"Schema validation failed for {row['source']}"
        assert row["records_in"] == 20
        assert row["compiled_rules_out"] == 20
        assert float(row["records_per_sec"]) > 0.0

    # 5. Regenerating the 6-file report pack (idempotent reuse & fresh miniature telemetry)
    regen_dir = tmp_path / "reports"
    regen_summary = GEN.generate_v22_validation_reports(output_dir=regen_dir)
    verified_regen = GEN.verify_generated_report_bundle(regen_dir)
    assert verified_regen == regen_summary

    committed_summary = _read_strict_json(SUMMARY_JSON_PATH)
    assert verified_regen == committed_summary
    for fname in GEN.REPORT_FILENAMES:
        out_path = regen_dir / fname
        st = os.lstat(out_path)
        assert not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)
        if os.name != "nt":
            assert stat.S_IMODE(st.st_mode) == 0o644
        assert out_path.read_text(encoding="utf-8") == (REPORTS_DIR / fname).read_text(encoding="utf-8")

    mini_reports_dir = tmp_path / "reports_from_mini"
    mini_summary = GEN.generate_v22_validation_reports(
        per_source_json=tmp_json,
        output_dir=mini_reports_dir,
    )
    verified_mini = GEN.verify_generated_report_bundle(mini_reports_dir)
    assert verified_mini == mini_summary
    assert verified_mini["per_source_benchmarks"]["environment"]["rows_per_source"] == 30
    for fname in GEN.REPORT_FILENAMES:
        out_path = mini_reports_dir / fname
        st = os.lstat(out_path)
        assert not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)
        if os.name != "nt":
            assert stat.S_IMODE(st.st_mode) == 0o644

    # Conflicting generator flags fail closed
    with pytest.raises(ValueError, match="cannot be combined"):
        GEN.generate_v22_validation_reports(
            per_source_json=tmp_json,
            run_per_source=True,
            output_dir=tmp_path / "conflict_reports",
        )


# ---------------------------------------------------------------------------
# Pillar 2: Boundary, Mode & Structural Gates
# ---------------------------------------------------------------------------


def test_pillar2_committed_report_bundle_modes_json_fences_links_and_ast() -> None:
    """All 6 report artifacts exist as non-symlink 0o644 regular files with valid JSON, fences, and links."""
    dir_st = os.lstat(REPORTS_DIR)
    assert not stat.S_ISLNK(dir_st.st_mode) and stat.S_ISDIR(dir_st.st_mode)

    actual_files = sorted(p.name for p in REPORTS_DIR.iterdir())
    assert actual_files == sorted(GEN.REPORT_FILENAMES), (
        f"Unexpected file set in {REPORTS_DIR}: {actual_files}"
    )

    for fname in GEN.REPORT_FILENAMES:
        fpath = REPORTS_DIR / fname
        assert os.path.lexists(str(fpath)), f"Missing report artifact: {fpath}"
        st = os.lstat(fpath)
        assert not stat.S_ISLNK(st.st_mode), f"Symlink report artifact forbidden: {fpath}"
        assert stat.S_ISREG(st.st_mode), f"Expected regular file: {fpath}"
        assert st.st_size > 0, f"Empty report artifact: {fpath}"
        if os.name != "nt":
            assert stat.S_IMODE(st.st_mode) == 0o644, (
                f"Expected 0o644 on {fname}, got {oct(stat.S_IMODE(st.st_mode))}"
            )

    # Strict Python 3.11 AST and 0o644 mode verification on scripts and this test suite
    for py_path in (BENCH_PER_SOURCE_PATH, GENERATOR_SCRIPT_PATH, Path(__file__).resolve()):
        src = py_path.read_text(encoding="utf-8")
        assert src.startswith("# SPDX-License-Identifier: Apache-2.0\n"), (
            f"Missing SPDX license header in {py_path}"
        )
        ast.parse(src, filename=str(py_path), feature_version=(3, 11))
        st = os.lstat(py_path)
        assert not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)
        if os.name != "nt":
            assert stat.S_IMODE(st.st_mode) == 0o644, (
                f"Expected 0o644 on {py_path.name}, got {oct(stat.S_IMODE(st.st_mode))}"
            )

    summary = _read_strict_json(SUMMARY_JSON_PATH)
    assert summary["schema_version"] == "vpp.v22_benchmark_report_pack.v1"
    assert summary["vpp_version"] == __version__

    for fname in GEN.MARKDOWN_REPORT_FILENAMES:
        md_path = REPORTS_DIR / fname
        text = md_path.read_text(encoding="utf-8")
        GEN.assert_balanced_markdown_fences(text, label=fname)
        GEN.assert_relative_links_exist(md_path, text)

    verified = GEN.verify_generated_report_bundle(REPORTS_DIR)
    assert verified == summary
    assert GEN.main(["--verify-only", "--output-dir", str(REPORTS_DIR)]) == 0


def test_pillar2_release_drift_gate_and_gitignore_tracking() -> None:
    """check_release_drift.py tracks all 8 new assets as 0o644, .gitignore un-ignores them, and drift is empty."""
    for rel in _EXPECTED_TRACKED_V22_FILES:
        assert rel in DRIFT.REQUIRED_TRACKED_FILES, (
            f"Missing {rel!r} in check_release_drift.REQUIRED_TRACKED_FILES"
        )
        assert rel in DRIFT.STATIC_0644_ASSETS, (
            f"Missing {rel!r} in check_release_drift.STATIC_0644_ASSETS"
        )

    gitignore_text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for expected_rule in (
        "!scripts/generate_v22_validation_reports.py",
        "!examples/v22-accuracy-and-scale-reports/",
        "!examples/v22-accuracy-and-scale-reports/**",
    ):
        assert expected_rule in gitignore_text, f"Missing {expected_rule!r} rule in .gitignore"

    if (REPO_ROOT / ".git").exists() and shutil.which("git") is not None:
        git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
        for rel in _EXPECTED_TRACKED_V22_FILES:
            proc = subprocess.run(
                ["git", "check-ignore", "-q", rel],
                cwd=REPO_ROOT,
                env=git_env,
                check=False,
            )
            assert proc.returncode != 0, f"Required tracked asset {rel!r} is gitignored"
        for private_rel in (
            "Dockerfile.lab",
            "docker-compose.lab.yml",
            ".lab_targets/run.log",
            "FINDINGS_BOARD.md",
        ):
            proc = subprocess.run(
                ["git", "check-ignore", "-q", private_rel],
                cwd=REPO_ROOT,
                env=git_env,
                check=False,
            )
            assert proc.returncode == 0, f"Private lab artifact {private_rel!r} must remain gitignored"

    drift_issues = DRIFT.check_repository_drift(repo_root=REPO_ROOT, expect_version=__version__)
    assert drift_issues == [], f"Unexpected repository drift issues: {drift_issues}"


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Artifact Numerical Parity
# ---------------------------------------------------------------------------


def test_pillar3_exact_cross_artifact_numerical_parity() -> None:
    """Exact numerical parity across accuracy_scorecard.json, summary JSON, and all 5 Markdown reports."""
    scorecard = _read_strict_json(SCORECARD_PATH)
    summary = _read_strict_json(SUMMARY_JSON_PATH)
    showcase = _read_strict_json(SHOWCASE_SUMMARY_PATH)

    readme_md = (REPORTS_DIR / "README.md").read_text(encoding="utf-8")
    acc_md = (REPORTS_DIR / "accuracy_validation_report.md").read_text(encoding="utf-8")
    ps_md = (REPORTS_DIR / "per_source_benchmark_report.md").read_text(encoding="utf-8")
    ops_md = (REPORTS_DIR / "operational_closed_loop_simulation_report.md").read_text(encoding="utf-8")
    scale_md = (REPORTS_DIR / "lifecycle_scaling_benchmark_report.md").read_text(encoding="utf-8")

    # 1. Layer 1 & Layer 2 scorecard <-> summary JSON parity
    acc = summary["accuracy_validation"]
    assert acc["suite"] == scorecard["suite"]
    assert acc["ground_truth_manifest_sha256"] == scorecard["ground_truth_manifest_sha256"]
    assert acc["overall_gates"] == scorecard["overall_gates"]
    assert acc["overall_gates"]["passed"] is True

    sc_l1 = scorecard["layer1_temporal_backtest"]
    sm_l1 = acc["layer1_temporal_backtest"]
    assert sm_l1["temporal_split"] == sc_l1["temporal_split"]
    assert sm_l1["temporal_split"]["train_records"] == 192
    assert sm_l1["temporal_split"]["eval_records"] == 534
    assert sm_l1["temporal_split"]["cve_overlap_count"] == 0
    assert sm_l1["temporal_split"]["in_kev_excluded_from_features"] is True

    sc_comp = sc_l1["models"]["vpp_composite"]
    sm_comp = sm_l1["models"]["vpp_composite"]
    assert sm_comp["alert_volume_reduction_at_recall_80_pct"] == sc_comp["alert_volume_reduction_at_recall_80_pct"] == 46.03
    assert sm_comp["alert_volume_reduction_at_recall_90_pct"] == sc_comp["alert_volume_reduction_at_recall_90_pct"] == 39.18
    assert sm_comp["alert_volume_details"]["recall_80"]["vpp_alerts_needed"] == 197
    assert sm_comp["alert_volume_details"]["recall_80"]["cvss_ge_7_alerts"] == 365
    assert sm_comp["roc_auc"] == sc_comp["roc_auc"] == 1.0
    assert sm_comp["pr_auc"] == sc_comp["pr_auc"] == 1.0
    assert sm_comp["brier_score"] == sc_comp["brier_score"] == 0.002663
    assert sm_comp["ece_10bin"] == sc_comp["ece_10bin"] == 0.037274

    sc_pk = sc_l1["models"]["vpp_pre_kev"]
    sm_pk = sm_l1["models"]["vpp_pre_kev"]
    assert sm_pk["brier_score"] == sc_pk["brier_score"] == 0.002494
    assert sm_pk["ece_10bin"] == sc_pk["ece_10bin"] == 0.040083
    assert sm_l1["baselines"]["baseline_cvss_7"]["confusion_matrix"]["alert_count"] == 365

    sc_l2 = scorecard["layer2_multi_scanner_corpus"]
    sm_l2 = acc["layer2_multi_scanner_corpus"]
    assert sm_l2["summary_metrics"] == sc_l2["summary_metrics"]
    assert sm_l2["summary_metrics"]["extraction_completeness"] == 1.0
    assert sm_l2["summary_metrics"]["wave2_extraction_completeness"] == 1.0
    assert sm_l2["summary_metrics"]["dedup_f1"] == 1.0
    assert sm_l2["summary_metrics"]["false_merge_rate"] == 0.0
    assert sm_l2["extraction"]["wave1_actual_raw_findings"] == 23
    assert sm_l2["extraction"]["wave2_actual_raw_findings"] == 13
    assert sm_l2["deduplication"]["actual_unique_findings"] == 16
    assert sm_l2["bod_26_04_slas"]["passed_cases"] == sm_l2["bod_26_04_slas"]["total_cases"] == 7
    assert sm_l2["closed_loop_handoff"]["actual_status"] == "VERIFIED_CLOSED"

    assert acc["extensions"]["ocsf"] == scorecard["extensions"]["ocsf"]
    assert acc["extensions"]["ocsf"]["fixtures_checked"] == 3
    assert acc["extensions"]["ocsf"]["passed"] is True
    assert acc["extensions"]["vex"] == scorecard["extensions"]["vex"]
    assert acc["extensions"]["vex"]["fixtures_checked"] == 2
    assert acc["extensions"]["vex"]["passed"] is True

    # 2. accuracy_validation_report.md table parity
    for expected_snippet in (
        "| Extraction Completeness (Wave 1 / Wave 2) | `>= 1.0` | `1.0` / `1.0` | PASS |",
        "| Cross-Scanner Deduplication F1 | `>= 0.95` | `1.0` | PASS |",
        "| False Merge Rate (NAT / Distinct Hosts) | `<= 0.0` | `0.0` | PASS |",
        "| **`vpp_composite`** (threshold `0.5`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | `0.002663` | `0.037274` |",
        "| **`vpp_pre_kev`** (threshold `0.5`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | `0.002494` | `0.040083` |",
        "| `baseline_cvss_7` (`CVSS >= 7.0`) | `365` |",
        "| **80% Recall Target** | `197` | `365` | **`46.03%`** | `317` | **`37.85%`** |",
        "| **90% Recall Target** | `222` | `365` | **`39.18%`** | `510` | **`56.47%`** |",
        "| **Total (8 formats)** | Wave 1 corpus | **`23 / 23`** | Wave 2 patched corpus | **`13 / 13`** | **`1.0`** |",
        "| OCSF Extension Fixtures (`2002` Vulnerability & `2003` Compliance) | **`3/3` passed** (`status: passed`) |",
        "| VEX Extension Fixtures (OpenVEX 0.2.0 & CycloneDX VEX) | **`2/2` passed** (`status: passed`) |",
    ):
        assert expected_snippet in acc_md, f"Missing accuracy table parity snippet: {expected_snippet}"

    # 3. per_source_benchmark_report.md parity
    ps = summary["per_source_benchmarks"]
    fusion = ps["cross_scanner_fusion"]
    assert fusion["formats_fused"] == 9
    assert fusion["raw_findings_total"] == 3247
    assert fusion["unique_findings"] == 367
    assert fusion["duplicates_collapsed"] == 2880
    assert fusion["dedup_compression_pct"] == 88.7
    assert fusion["false_merges"] == 0
    assert fusion["cloud_assets_correlated"] == 3
    assert fusion["cloud_correlation_accuracy"] == 1.0
    assert fusion["checkpoint_wal_bytes_after"] == 0

    for expected_snippet in (
        "| Formats Fused Together | `9` |",
        "| Raw Findings Ingested | `3,247` |",
        "| Unique Canonical Findings | `367` |",
        "| Duplicates Collapsed | `2,880` (`88.7%`) |",
        "| False Merges (NAT / Shadow Traps) | `0` (`0.0000`) |",
        "| Cloud Assets Correlated (AWS/GCP/Azure) | `3` (`1.0000`) |",
        "| Post-Checkpoint WAL Size | `0 B` |",
    ):
        assert expected_snippet in ps_md, f"Missing fusion table parity snippet: {expected_snippet}"

    assert len(ps["finding_sources"]) == 11
    for row in ps["finding_sources"]:
        row_prefix = (
            f"| `{row['source_id']}` | `{row['detected_format']}` | `{row['input_bytes']:,}` "
            f"| `{row['raw_findings_ingested']:,} / {row['raw_findings_expected']:,}` "
            f"| `{row['extraction_completeness']:.4f}` |"
        )
        assert row_prefix in ps_md, f"Missing finding stream row in per_source report: {row_prefix}"
        assert f"`{row['findings_per_sec']:,.2f}`" in ps_md

    assert len(ps["cmdb_compilers"]) == 11
    for row in ps["cmdb_compilers"]:
        cmdb_row = (
            f"| `{row['source']}` | `{row['auto_detected_source']}` | `{row['input_bytes']:,}` "
            f"| `{row['records_in']:,}` | `{row['compiled_rules_out']:,}` "
            f"| `{row['compile_ms']:.3f}` | `{row['records_per_sec']:,.2f}` | PASS |"
        )
        assert cmdb_row in ps_md, f"Missing CMDB compiler row in per_source report: {cmdb_row}"

    # 4. operational_closed_loop_simulation_report.md parity
    ops = summary["operational_closed_loop_simulation"]
    fleet = ops["fleet_15_service_closed_loop"]
    assert fleet["total_services"] == 15
    assert fleet["segmented_subnets"] == 3
    assert fleet["wave1"]["matched_assets"] == 13
    assert fleet["wave1"]["shadow_assets"] == 2
    assert fleet["wave1"]["kev_findings"] == 3
    assert fleet["pre_patch_gate"]["status"] == "UNRESOLVED"
    assert fleet["pre_patch_gate"]["exit_code"] == 2
    assert fleet["wave2_verification"]["status"] == "VERIFIED_CLOSED"
    assert fleet["wave2_verification"]["exit_code"] == 0
    assert fleet["wave2_verification"]["kev_findings_before"] == 3
    assert fleet["wave2_verification"]["kev_findings_after"] == 0

    for subnet in fleet["subnets"]:
        for svc in subnet["services"]:
            svc_cell = f"| `{svc['hostname']}` | `{svc['ip']}` | `{svc['inventory_status']}` |"
            assert svc_cell in ops_md, f"Missing fleet topology service row: {svc_cell}"

    for expected_snippet in (
        "| Total Distinct Assets (`matched` / `unmatched_shadow`) | `15` (`13` / `2`) | `15` (`13` / `2`) |",
        "| Active CISA KEV Findings (`CVE-2021-44228`) | `3` | `0` |",
        "| Handoff Gate Status (`--fail-on handoff-unverified`) | `UNRESOLVED` (exit `2`) | **`VERIFIED_CLOSED`** (exit `0`) |",
        "| `UNRESOLVED` | `--fail-on handoff-unverified` | `2` |",
        "| `PARTIALLY_CLOSED` | `--fail-on handoff-unverified` | `2` |",
        "| `REGRESSED_OR_NEW_EXPOSURE` | `--fail-on handoff-unverified` | `2` |",
        "| `UNVERIFIED_ASSET_MISSING` | `--fail-on handoff-unverified` | `2` |",
        "| `VEX_CONFLICT_OVERRIDE` | `--vex` | `0` |",
        "| `stale-assumption` | `--fail-on stale-assumption` | `2` |",
    ):
        assert expected_snippet in ops_md, f"Missing operational table snippet: {expected_snippet}"

    xref = ops["six_scanner_showcase_cross_reference"]
    assert xref["wave1_findings"] == int(showcase["wave1_summary"]["total_findings"])
    assert xref["wave2_findings"] == int(showcase["wave2_summary"]["total_findings"])
    assert xref["top_3_risk_reduction_pct"] == float(showcase["simulations"]["top_3"]["risk_reduction_pct"])
    assert f"**`{xref['top_3_risk_reduction_pct']:.1f}%`**" in ops_md

    # 5. lifecycle_scaling_benchmark_report.md parity
    scale_points = summary["lifecycle_scaling_benchmarks"]["scale_points"]
    assert [pt["raw_findings"] for pt in scale_points] == [250000, 500000, 1000000]
    pt_1m = scale_points[-1]
    assert pt_1m["unique_findings"] == 560706
    assert pt_1m["peak_rss_mib"] == 12280.7
    assert pt_1m["db_size_mib"] == 723.26
    assert pt_1m["wal_bytes_after"] == 0
    assert pt_1m["diff_verify_status"] == "VERIFIED_CLOSED"

    for pt in scale_points:
        expected_row = (
            f"| **{pt['raw_findings']:,}** | `{pt['unique_findings']:,}` "
            f"| `{pt['total_assets']:,}` (`{pt['shadow_assets']:,}`) "
            f"| `{pt['wave1_sec']:.3f}s` "
            f"| `{pt['checkpoint_sec']:.4f}s` (`WAL {pt['wal_bytes_before']} -> {pt['wal_bytes_after']} B`) "
            f"| `{pt['handoff_sec']:.3f}s` (`{pt['handoff_closed_findings']:,}` closed) "
            f"| `{pt['ro_query_ms']:.2f} ms` "
            f"| `{pt['render_sec']:.3f}s` "
            f"| `{pt['diff_verify_sec']:.3f}s` (`{pt['diff_verify_status']}`) "
            f"| `{pt['peak_rss_mib']:,.2f}` "
            f"| `{pt['db_size_mib']:.2f}` |"
        )
        assert expected_row in scale_md, f"Missing scaling row in lifecycle report: {expected_row}"

    # 6. README.md headline scorecard parity
    for headline_token in (
        f"v{__version__}",
        "46.03% fewer alerts",
        "39.18%",
        "`23/23`",
        "`13/13`",
        "`3/3` OCSF",
        "`2/2` VEX",
        "`88.7%` compression",
        "`11/11` CMDB compilers",
        "`15` isolated services",
        "KEVs `3 -> 0`",
        "`1,000,000` raw",
        "`12,280.70 MiB`",
        "`723.26 MiB`",
    ):
        assert headline_token in readme_md, f"Missing headline token in README.md: {headline_token}"


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Sanitization & Fail-Closed Rejection Gates
# ---------------------------------------------------------------------------


def test_pillar4_every_tracked_report_passes_sanitization_and_htmlparser_zero_script() -> None:
    """Every tracked report file passes assert_zero_sensitive_markers and HTMLParser zero-<script> check."""
    # Self-proof: HTMLParser(convert_charrefs=False) must reject raw <script> tags
    with pytest.raises(AssertionError, match="Raw <script> tag detected"):
        _assert_zero_raw_script_tags(
            "<p>probe</p><script>alert(1)</script>",
            label="self_proof",
        )

    tracked_files = sorted(REPORTS_DIR.iterdir())
    assert [p.name for p in tracked_files] == sorted(GEN.REPORT_FILENAMES)

    for fpath in tracked_files:
        raw_text = fpath.read_text(encoding="utf-8")
        GEN.assert_zero_sensitive_markers(raw_text, label=fpath.name)
        _assert_zero_raw_script_tags(raw_text, label=fpath.name)

    summary = _read_strict_json(SUMMARY_JSON_PATH)
    for jpath, val in GEN._iter_json_strings(summary):
        GEN.assert_zero_sensitive_markers(val, label=f"summary:{jpath}")
        _assert_zero_raw_script_tags(val, label=f"summary:{jpath}")


_HOSTILE_SANITIZATION_PAYLOADS: Tuple[Tuple[str, str], ...] = (
    ("rfc1918_10", "10.0.0.3"),
    ("rfc1918_172", "172.28.40.10"),
    ("rfc1918_192", "192.168.1.50"),
    ("loopback_127", "127.0.0.1"),
    ("link_local_169", "169.254.169.254"),
    ("dockerfile_lab", "Dockerfile.lab"),
    ("compose_lab", "docker-compose.lab.yml"),
    ("nas_vpp_lab", "nas-vpp-lab.sh"),
    ("lab_targets", ".lab_targets"),
    ("findings_board", "FINDINGS_BOARD.md"),
    ("host_home_shade", "/home/shade/VulnParse-Pin/private.txt"),
    ("lab_runner", "lab-runner"),
    ("truenas", "truenas"),
    ("raw_script", "<script>alert(1)</script>"),
    ("raw_onerror", "<img src=x onerror=alert(1)>"),
    ("html_escaped_script", "&lt;script&gt;alert(1)&lt;/script&gt;"),
    ("html_escaped_onerror", "&lt;img src=x onerror=alert(1)&gt;"),
    ("url_encoded_script", "%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
    ("url_encoded_onerror", "%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"),
    ("double_url_script", "%253Cscript%253Ealert(1)%253C%252Fscript%253E"),
    ("url_encoded_rfc1918", urllib.parse.quote("10.0.0.3", safe="")),
    ("html_entity_rfc1918", "&#49;0.0.0.3"),
)


@pytest.mark.parametrize(
    ("case_id", "payload"),
    _HOSTILE_SANITIZATION_PAYLOADS,
    ids=[case_id for case_id, _ in _HOSTILE_SANITIZATION_PAYLOADS],
)
def test_pillar4_assert_zero_sensitive_markers_fails_closed_on_hostile_payloads(
    case_id: str,
    payload: str,
) -> None:
    """assert_zero_sensitive_markers rejects private IPs, lab markers, host paths, and XSS payloads."""
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(
            f"Sanitization probe ({case_id}): {payload}",
            label=f"probe_{case_id}",
        )


def test_pillar4_assert_zero_sensitive_markers_allows_clean_rfc5737_and_semver() -> None:
    """RFC 5737 TEST-NET CIDRs, RFC 2606 example.invalid domains, and SemVer pass cleanly."""
    clean_text = (
        f"VulnParse-Pin v{__version__} scanned 198.51.100.10, 203.0.113.10, and 192.0.2.10 "
        "(edge-01.example.invalid) running Node 10.0.0 and Python 3.12.16."
    )
    GEN.assert_zero_sensitive_markers(clean_text, label="clean_rfc5737.md")


def test_pillar4_verify_generated_report_bundle_fails_closed_on_tampering(
    tmp_path: Path,
) -> None:
    """verify_generated_report_bundle rejects non-finite JSON, drift, symlinks, bad modes, bad links, and open fences."""
    # Baseline clean copy must pass before testing each failure mode
    baseline_dir = _copy_clean_report_bundle(tmp_path / "clean_baseline")
    GEN.verify_generated_report_bundle(baseline_dir)

    # 1. NaN injected into sanitized_v22_benchmark_summary.json
    nan_dir = _copy_clean_report_bundle(tmp_path / "bad_nan")
    nan_json_path = nan_dir / "sanitized_v22_benchmark_summary.json"
    raw_json = nan_json_path.read_text(encoding="utf-8")
    nan_mutated = raw_json.replace('"brier_score": 0.002663', '"brier_score": NaN', 1)
    assert nan_mutated != raw_json
    nan_json_path.write_text(nan_mutated, encoding="utf-8")
    if os.name != "nt":
        os.chmod(nan_json_path, 0o644)
    with pytest.raises(ValueError, match="Non-finite"):
        GEN.verify_generated_report_bundle(nan_dir)

    # 2. Infinity injected into sanitized_v22_benchmark_summary.json
    inf_dir = _copy_clean_report_bundle(tmp_path / "bad_inf")
    inf_json_path = inf_dir / "sanitized_v22_benchmark_summary.json"
    inf_mutated = raw_json.replace('"brier_score": 0.002663', '"brier_score": Infinity', 1)
    assert inf_mutated != raw_json
    inf_json_path.write_text(inf_mutated, encoding="utf-8")
    if os.name != "nt":
        os.chmod(inf_json_path, 0o644)
    with pytest.raises(ValueError, match="Non-finite"):
        GEN.verify_generated_report_bundle(inf_dir)

    # 3. Tampered accuracy metric drifting from accuracy_scorecard.json
    drift_dir = _copy_clean_report_bundle(tmp_path / "bad_drift")
    drift_json_path = drift_dir / "sanitized_v22_benchmark_summary.json"
    drift_obj = _read_strict_json(drift_json_path)
    drift_obj["accuracy_validation"]["layer1_temporal_backtest"]["models"]["vpp_composite"][
        "alert_volume_reduction_at_recall_80_pct"
    ] = 99.99
    drift_json_path.write_text(
        json.dumps(drift_obj, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        os.chmod(drift_json_path, 0o644)
    with pytest.raises(ValueError, match="diverges"):
        GEN.verify_generated_report_bundle(drift_dir)

    # 4. Symlinked output directory
    symlink_dir = tmp_path / "symlink_bundle_dir"
    symlink_dir.symlink_to(baseline_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        GEN.verify_generated_report_bundle(symlink_dir)

    # 5. Symlinked report file inside output directory
    symlink_file_dir = _copy_clean_report_bundle(tmp_path / "bad_symlink_file")
    external_readme = tmp_path / "external_readme.md"
    external_readme.write_text((REPORTS_DIR / "README.md").read_text(encoding="utf-8"), encoding="utf-8")
    if os.name != "nt":
        os.chmod(external_readme, 0o644)
    readme_target = symlink_file_dir / "README.md"
    readme_target.unlink()
    readme_target.symlink_to(external_readme)
    with pytest.raises(ValueError, match="symlink"):
        GEN.verify_generated_report_bundle(symlink_file_dir)

    # 6. 0o600 file mode on a static report file
    if os.name != "nt":
        bad_mode_dir = _copy_clean_report_bundle(tmp_path / "bad_mode")
        os.chmod(bad_mode_dir / "README.md", 0o600)
        with pytest.raises(ValueError, match="0o644"):
            GEN.verify_generated_report_bundle(bad_mode_dir)

    # 7. Broken relative Markdown link
    bad_link_dir = _copy_clean_report_bundle(tmp_path / "bad_link")
    bad_link_md = bad_link_dir / "README.md"
    bad_link_md.write_text(
        bad_link_md.read_text(encoding="utf-8") + "\nSee [Broken Report](nonexistent_report.md).\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        os.chmod(bad_link_md, 0o644)
    with pytest.raises(ValueError, match="Broken relative link"):
        GEN.verify_generated_report_bundle(bad_link_dir)

    # 8. Unbalanced Markdown code fence
    bad_fence_dir = _copy_clean_report_bundle(tmp_path / "bad_fence")
    bad_fence_md = bad_fence_dir / "accuracy_validation_report.md"
    bad_fence_md.write_text(
        bad_fence_md.read_text(encoding="utf-8") + "\n```bash\necho unclosed_fence\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        os.chmod(bad_fence_md, 0o644)
    with pytest.raises(ValueError, match="Unbalanced Markdown code fence"):
        GEN.verify_generated_report_bundle(bad_fence_dir)

    # 9. Sensitive marker injected inside a Markdown report
    bad_marker_dir = _copy_clean_report_bundle(tmp_path / "bad_marker")
    bad_marker_md = bad_marker_dir / "per_source_benchmark_report.md"
    bad_marker_md.write_text(
        bad_marker_md.read_text(encoding="utf-8") + "\nLeaked host: 10.0.0.3\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        os.chmod(bad_marker_md, 0o644)
    with pytest.raises(ValueError, match="Sensitive marker blocked"):
        GEN.verify_generated_report_bundle(bad_marker_dir)


def test_pillar4_r2p2_01_ip_boundary_leading_zero_and_ipv6_bypass_gates() -> None:
    """R2P2-01: Reject trailing-dot, dot-prefixed, leading-zero IPv4 and expanded/IPv4-mapped IPv6."""
    hostile_ips: Tuple[Tuple[str, str], ...] = (
        ("trailing_dot_10", "Scanner host was 10.0.0.3."),
        ("trailing_dot_192", "Gateway IP is 192.168.1.50."),
        ("trailing_dot_127", "Bound to 127.0.0.1."),
        ("trailing_dot_169", "Metadata endpoint 169.254.169.254."),
        ("trailing_dot_0", "Listen on 0.0.0.0."),
        ("dot_prefixed_10", "Prefix .10.0.0.3 leaked"),
        ("dot_prefixed_127", "Prefix .127.0.0.1 leaked"),
        ("leading_zero_octet_10", "Host 10.0.0.03"),
        ("leading_zero_mid_10", "Host 10.00.0.3"),
        ("leading_zero_first_10", "Host 010.0.0.3"),
        ("leading_zero_172", "Host 172.016.0.1"),
        ("leading_zero_first_172", "Host 0172.16.0.1"),
        ("leading_zero_192", "Host 192.0168.1.50"),
        ("leading_zero_127", "Host 127.0.0.01"),
        ("leading_zero_169", "Host 169.0254.169.254"),
        ("leading_zero_0", "Host 00.00.00.00"),
        ("ipv6_expanded_loopback", "Loopback 0:0:0:0:0:0:0:1."),
        ("ipv6_padded_loopback", "Loopback 0000:0000:0000:0000:0000:0000:0000:0001"),
        ("ipv6_compressed_loopback", "Loopback [::1]:8080"),
        ("ipv6_padded_compressed_loopback", "Loopback ::0001"),
        ("ipv6_zero_prefix_loopback", "Loopback 0::1"),
        ("ipv6_link_local", "Interface fe80::1"),
        ("ipv6_link_local_bare", "Prefix fe80::"),
        ("ipv6_ula_fc", "Prefix fc00::1"),
        ("ipv6_ula_fd", "Prefix fd00::1"),
        ("ipv6_mapped_hex_10", "Mapped ::ffff:0a00:0003"),
        ("ipv6_mapped_hex_10_short", "Mapped ::ffff:a00:3"),
        ("ipv6_mapped_hex_127", "Mapped ::ffff:7f00:0001"),
        ("ipv6_mapped_hex_192", "Mapped ::ffff:c0a8:0132"),
        ("ipv6_mapped_hex_172_low", "Mapped ::ffff:ac10:0001"),
        ("ipv6_mapped_hex_172_high", "Mapped ::ffff:ac1f:ffff"),
        ("ipv6_mapped_hex_169", "Mapped ::ffff:a9fe:a9fe"),
        ("ipv6_mapped_hex_0", "Mapped ::ffff:0000:0000"),
        ("ipv6_mapped_hex_0_short", "Mapped ::ffff:0:0"),
        ("ipv6_mapped_expanded_10", "Mapped 0:0:0:0:0:ffff:0a00:0003"),
        ("ipv6_mapped_dotted_10", "Mapped ::ffff:10.0.0.3"),
        ("ipv6_zero_after_dbl_colon_1", "Loopback ::0:1"),
        ("ipv6_zero_after_dbl_colon_2", "Loopback ::0:0:1"),
        ("ipv6_zero_both_sides_loopback", "Loopback 0::0:1"),
        ("ipv6_zero_unspecified_1", "Unspecified ::0"),
        ("ipv6_zero_unspecified_2", "Unspecified 0::0"),
        ("ipv6_zero_after_dbl_colon_mapped_1", "Mapped ::0:ffff:0a00:0003"),
        ("ipv6_zero_after_dbl_colon_mapped_2", "Mapped 0::0:ffff:0a00:0003"),
        ("ipv6_zero_after_dbl_colon_mapped_127", "Mapped ::0:0:ffff:7f00:0001"),
    )
    for case_id, payload in hostile_ips:
        with pytest.raises(ValueError, match="Sensitive marker blocked"):
            GEN.assert_zero_sensitive_markers(payload, label=f"r2p2_01_{case_id}")

    # 5-segment version strings, RFC 5737 sentence-ending IPs, and doc/public IPv6 remain allowed
    benign_samples: Tuple[str, ...] = (
        "Release 1.10.0.0.3 and build 10.0.0.3.1 passed.",
        "Edge host is 198.51.100.10. App host is 203.0.113.10. Data host is 192.0.2.10.",
        "Documentation IPv6 2001:db8::1 and mapped RFC 5737 ::ffff:c633:640a.",
        "Non-private mapped ::ffff:ac0f:0001 and ::ffff:ac20:0001.",
    )
    for sample in benign_samples:
        GEN.assert_zero_sensitive_markers(sample, label="r2p2_01_benign")


def test_pillar4_r2p2_02_host_path_file_uri_obfuscated_scheme_and_deep_encoding_gates() -> None:
    """R2P2-02: Reject colon-prefixed/boundary host paths, file:/+, obfuscated URI schemes, and 4x encodings."""
    hostile_cases: Tuple[Tuple[str, str], ...] = (
        ("bare_tmp", "Scratch stored in /tmp"),
        ("colon_tmp", "dir:/tmp"),
        ("bare_root", "Home is /root"),
        ("colon_root", "cwd:/root"),
        ("colon_home_user", "path:/home/alice"),
        ("colon_home_bare", "host:/home"),
        ("bare_home", "Inspect /home"),
        ("colon_users_bare", "path:/Users"),
        ("bare_etc", "cd /etc"),
        ("colon_var_bare", "dir:/var"),
        ("bare_users_user", "path /Users/bob"),
        ("bare_var_lib_vpp", "State at /var/lib/vpp"),
        ("colon_var_lib_vpp", "db:/var/lib/vpp"),
        ("bare_etc_passwd", "Read /etc/passwd"),
        ("file_uri_single_slash", "file:/etc/passwd"),
        ("file_uri_triple_slash", "file:///etc/passwd"),
        ("file_uri_upper", "FILE:/tmp"),
        ("file_uri_tab_after_name", "file\t:/secret"),
        ("file_uri_tab_mid_name", "fi\tle:/secret"),
        ("file_uri_entity_tab", "file&#x09;:/secret"),
        ("file_uri_url_tab", "file%09:/secret"),
        ("tab_obfuscated_js", "java\tscript:alert(1)"),
        ("newline_obfuscated_js", "java\nscript:alert(1)"),
        ("entity_tab_obfuscated_js", "javascript&#x09;:alert(1)"),
        ("url_tab_obfuscated_js", "java%09script:alert(1)"),
        ("vbscript_scheme", "vbscript:msgbox(1)"),
        ("vbscript_obfuscated", "vb\tscript:msgbox(1)"),
        ("data_svg_xml", "data:image/svg+xml;base64,PHN2Zz4="),
        ("data_svg_xml_ws", "data:\timage/svg+xml,<svg/>"),
        ("quad_url_script", "%2525253Cscript%2525253Ealert(1)"),
        ("quad_url_home_shade", "%2525252Fhome%2525252Fshade"),
        ("quad_html_script", "&amp;amp;amp;lt;script&amp;amp;amp;gt;"),
    )
    for case_id, payload in hostile_cases:
        with pytest.raises(ValueError):
            GEN.assert_zero_sensitive_markers(payload, label=f"r2p2_02_{case_id}")

    # Benign URLs, CLI flags, and relative repository paths remain allowed
    GEN.assert_zero_sensitive_markers(
        "Docs at https://example.com/home and https://example.com/tmp/guide --profile bod-26-04 "
        "for non-root container users (see examples/validation-reports/README.md).",
        label="r2p2_02_benign",
    )


def test_pillar4_r2p2_03_link_containment_fd_hygiene_and_db_no_post_replace_chmod(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R2P2-03: Enforce link containment, symlink-component rejection, zero FD leaks, and zero post-replace chmod."""
    # 1. Escaping relative link ../../pyproject.toml must fail closed from both REPORTS_DIR and tmp bundle
    with pytest.raises(ValueError, match="escapes allowed directory"):
        GEN.assert_relative_links_exist(
            REPORTS_DIR / "README.md",
            "See [Pyproject](../../pyproject.toml).\n",
        )

    escape_bundle = _copy_clean_report_bundle(tmp_path / "escape_bundle")
    escape_md = escape_bundle / "README.md"
    escape_md.write_text(
        escape_md.read_text(encoding="utf-8") + "\n[Escape](../../pyproject.toml)\n",
        encoding="utf-8",
    )
    if os.name != "nt":
        os.chmod(escape_md, 0o644)
    with pytest.raises(ValueError, match="escapes allowed directory"):
        GEN.verify_generated_report_bundle(escape_bundle)

    # 1b. Relative links containing "://" in fragment or query MUST NOT bypass containment/existence checks
    for scheme_trick in (
        "[Escape](../../pyproject.toml#://)",
        "[Escape](../../pyproject.toml?x=http://y)",
    ):
        with pytest.raises(ValueError, match="escapes allowed directory"):
            GEN.assert_relative_links_exist(REPORTS_DIR / "README.md", f"{scheme_trick}\n")
    with pytest.raises(ValueError, match="Broken relative link"):
        GEN.assert_relative_links_exist(REPORTS_DIR / "README.md", "[Broken](missing.md#://)\n")
    # Real anchored scheme links still allowed
    GEN.assert_relative_links_exist(REPORTS_DIR / "README.md", "[External](https://example.com/a#b)\n")

    # Drift gate Gate 6 also rejects broken relative links containing "://" in fragment/query
    fake_repo = tmp_path / "drift_scheme_repo"
    (fake_repo / "documentation" / "docs").mkdir(parents=True)
    (fake_repo / "documentation" / "mkdocs.yml").write_text(
        "\n".join(f"  - Page {i}: p{i}.md" for i in range(32)) + "\n",
        encoding="utf-8",
    )
    for i in range(32):
        (fake_repo / "documentation" / "docs" / f"p{i}.md").write_text("# Ok\n", encoding="utf-8")
    (fake_repo / "documentation" / "docs" / "Input_Scan_Schemas.md").write_text("SARIF 2.1.0\n", encoding="utf-8")
    (fake_repo / "documentation" / "docs" / "Installation.md").write_text("textual>=2.1.0\n", encoding="utf-8")
    (fake_repo / "README.md").write_text("[Broken](missing.md#://)\n[BrokenQ](missing.md?x=http://y)\n", encoding="utf-8")
    drift_gate6 = DRIFT._check_gate6_docs_and_mkdocs(fake_repo, __version__)
    assert any("missing.md#://" in item for item in drift_gate6)
    assert any("missing.md?x=http://y" in item for item in drift_gate6)

    # 2. Allowed sibling public-docs directory ONLY applies inside examples/v22-accuracy-and-scale-reports
    GEN.assert_relative_links_exist(
        REPORTS_DIR / "README.md",
        "See [Showcase](../validation-reports/README.md).\n",
    )
    with pytest.raises(ValueError, match="escapes allowed directory"):
        GEN.assert_relative_links_exist(
            escape_bundle / "README.md",
            "See [Sibling](../clean_baseline/README.md).\n",
        )

    # 3. Symlinked intermediate directory inside bundle (sub_symlink/README.md & sub_symlink/../README.md) must fail closed
    sym_subdir_bundle = _copy_clean_report_bundle(tmp_path / "sym_subdir_bundle")
    (sym_subdir_bundle / "sub_symlink").symlink_to(sym_subdir_bundle, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        GEN.assert_relative_links_exist(
            sym_subdir_bundle / "README.md",
            "See [Indirect](sub_symlink/README.md).\n",
        )
    with pytest.raises(ValueError, match="symlink"):
        GEN.assert_relative_links_exist(
            sym_subdir_bundle / "README.md",
            "See [DotDotIndirect](sub_symlink/../README.md).\n",
        )

    # 4. Pre-flight relative link check in _write_bundle_transactional rejects bad links BEFORE creating/mutating output_dir
    untouched_dir = tmp_path / "never_created_bundle"
    bad_deliverables = {fname: (REPORTS_DIR / fname).read_text(encoding="utf-8") for fname in GEN.REPORT_FILENAMES}
    bad_deliverables["README.md"] += "\n[Broken](does_not_exist.md)\n"
    with pytest.raises(ValueError, match="Broken relative link"):
        GEN._write_bundle_transactional(untouched_dir, bad_deliverables)
    assert not untouched_dir.exists(), "Pre-flight link failure must not create or mutate output_dir"

    # 5. Zero FD leak when fcntl.flock fails inside _write_bundle_transactional
    if GEN.fcntl is not None and os.name != "nt":
        lock_fail_dir = tmp_path / "lock_fail_bundle"
        lock_fail_dir.mkdir(parents=True)
        opened_dir_fds: List[int] = []
        closed_fds: List[int] = []
        real_open = os.open
        real_close = os.close

        def _tracking_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            fd_val = real_open(path, flags, *args, **kwargs)
            if Path(str(path)) == lock_fail_dir:
                opened_dir_fds.append(fd_val)
            return fd_val

        def _tracking_close(fd_val: int) -> None:
            closed_fds.append(fd_val)
            real_close(fd_val)

        def _boom_flock(_fd: int, _op: int) -> None:
            raise OSError("simulated flock failure")

        clean_deliverables = {
            fname: (REPORTS_DIR / fname).read_text(encoding="utf-8") for fname in GEN.REPORT_FILENAMES
        }
        try:
            monkeypatch.setattr(os, "open", _tracking_open)
            monkeypatch.setattr(os, "close", _tracking_close)
            monkeypatch.setattr(GEN.fcntl, "flock", _boom_flock)
            with pytest.raises(OSError, match="simulated flock failure"):
                GEN._write_bundle_transactional(lock_fail_dir, clean_deliverables)
        finally:
            monkeypatch.undo()
        assert len(opened_dir_fds) == 1
        assert opened_dir_fds[0] in closed_fds, "dir_fd leaked when fcntl.flock raised"

    # 6. verify_generated_report_bundle rejects non-regular FIFO via O_NONBLOCK + fstat(fd) without hanging
    if os.name == "posix" and hasattr(os, "mkfifo"):
        fifo_bundle = _copy_clean_report_bundle(tmp_path / "fifo_bundle")
        fifo_readme = fifo_bundle / "README.md"
        fifo_readme.unlink()
        os.mkfifo(fifo_readme, 0o644)
        with pytest.raises(ValueError, match="Expected regular file"):
            GEN.verify_generated_report_bundle(fifo_bundle)

    # 7. _atomic_write_bytes uses fchmod (never path-based os.chmod) and cleans up temp file on BaseException
    kb_dir = tmp_path / "kb_interrupt"
    kb_dir.mkdir(parents=True)

    if os.name == "posix" and hasattr(os, "fchmod"):
        path_chmod_calls: List[str] = []

        def _forbid_chmod(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
            path_chmod_calls.append(f"{path}:{oct(mode)}")

        try:
            monkeypatch.setattr(os, "chmod", _forbid_chmod)
            GEN._atomic_write_bytes(kb_dir / "clean.md", b"ok\n")
        finally:
            monkeypatch.undo()
        assert path_chmod_calls == [], f"_atomic_write_bytes unexpectedly called os.chmod: {path_chmod_calls}"
        assert stat.S_IMODE(os.lstat(kb_dir / "clean.md").st_mode) == 0o644
        (kb_dir / "clean.md").unlink()

    def _interrupt_replace(_src: Any, _dst: Any) -> None:
        raise KeyboardInterrupt("simulated interrupt")

    try:
        monkeypatch.setattr(os, "replace", _interrupt_replace)
        with pytest.raises(KeyboardInterrupt):
            GEN._atomic_write_bytes(kb_dir / "target.md", b"payload\n")
    finally:
        monkeypatch.undo()
    assert list(kb_dir.iterdir()) == [], "Staging temp file was not cleaned up on BaseException"

    # 8. open_for_write_non_pfh (db.py) MUST NEVER call os.chmod after os.replace (uses fchmod before replace)
    if os.name == "posix":
        for desired_mode in (0o600, 0o644):
            events: List[str] = []
            real_chmod = os.chmod
            real_replace = os.replace

            def _record_chmod(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
                events.append(f"chmod:{path}")
                real_chmod(path, mode, *args, **kwargs)

            def _record_replace(src: Any, dst: Any) -> None:
                events.append("replace")
                real_replace(src, dst)

            target_file = tmp_path / f"non_pfh_{oct(desired_mode)}.txt"
            try:
                monkeypatch.setattr(os, "chmod", _record_chmod)
                monkeypatch.setattr(os, "replace", _record_replace)
                with open_for_write_non_pfh(target_file, file_mode=desired_mode) as handle:
                    handle.write("verified\n")
            finally:
                monkeypatch.undo()

            assert "replace" in events
            replace_idx = events.index("replace")
            post_replace_chmods = [ev for ev in events[replace_idx + 1 :] if ev.startswith("chmod:")]
            assert post_replace_chmods == [], (
                f"open_for_write_non_pfh called path-based os.chmod after os.replace: {events}"
            )
            assert stat.S_IMODE(os.lstat(target_file).st_mode) == desired_mode


def test_pillar4_r2p2_04_report_precision_host_class_drift_leaks_and_ignores() -> None:
    """R2P2-04: Verify 3-decimal max_detect_ms, truthful RAM host-class, expanded drift leak regex, and ignores."""
    ps_md = (REPORTS_DIR / "per_source_benchmark_report.md").read_text(encoding="utf-8")
    assert "<= 13.405 ms" in ps_md
    assert "<= 13.4 ms" not in ps_md
    assert "520.690 ms" in ps_md

    # Verify host-class truthfulness for non-32GB and None RAM telemetry
    base_summary = _read_strict_json(SUMMARY_JSON_PATH)

    summary_64 = copy.deepcopy(base_summary)
    summary_64["per_source_benchmarks"]["environment"]["ram_gib_rounded"] = 64
    rendered_64 = GEN._render_per_source_report(summary_64)
    assert "`64 GiB`" in rendered_64
    assert "32 GB` host class" not in rendered_64
    assert "32 GB host class" not in rendered_64

    summary_none = copy.deepcopy(base_summary)
    summary_none["per_source_benchmarks"]["environment"]["ram_gib_rounded"] = None
    rendered_none = GEN._render_per_source_report(summary_none)
    assert "`N/A`" in rendered_none
    assert "None GiB" not in rendered_none
    assert "32 GB` host class" not in rendered_none

    summary_32 = copy.deepcopy(base_summary)
    summary_32["per_source_benchmarks"]["environment"]["ram_gib_rounded"] = 32
    rendered_32 = GEN._render_per_source_report(summary_32)
    assert "`32 GiB` rounded (`32 GB` host class)" in rendered_32

    # Verify expanded _PRIVATE_LAB_LEAK_RE in check_release_drift.py (case-insensitive)
    for leak_token in (
        "FINDINGS_BOARD.md",
        "findings_board.md",
        "nas-ug-lab.sh",
        "NAS-VPP-LAB.SH",
        "10.0.0.3",
        "lab-runner",
        "TrueNAS",
        "/home/shade",
    ):
        issues = DRIFT.check_public_doc_text_leaks(f"Private ref: {leak_token}", "synthetic.md")
        assert issues, f"check_public_doc_text_leaks failed to reject {leak_token!r}"
    assert DRIFT.check_public_doc_text_leaks("Public test IP 198.51.100.10 and 10.0.0.30", "synthetic.md") == []

    # Verify .dockerignore excludes sanitized_v22_benchmark_summary.json
    dockerignore_lines = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert DRIFT.is_dockerignored(
        "examples/v22-accuracy-and-scale-reports/sanitized_v22_benchmark_summary.json",
        dockerignore_lines,
    )

    # Verify .gitignore trailing sensitive block ignores *.vpp.db*, nas-vpp-lab.sh, and nas-ug-lab.sh
    # even inside un-ignored directories
    if (REPO_ROOT / ".git").exists() and shutil.which("git") is not None:
        git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
        for must_ignore in (
            "examples/v22-accuracy-and-scale-reports/temp.vpp.db",
            "examples/v22-accuracy-and-scale-reports/temp.vpp.db.wal",
            "examples/v22-accuracy-and-scale-reports/nas-vpp-lab.sh",
            "examples/v22-accuracy-and-scale-reports/nas-ug-lab.sh",
            "nas-vpp-lab.sh",
            "nas-ug-lab.sh",
            "scratch.vpp.db",
        ):
            proc = subprocess.run(
                ["git", "check-ignore", "-q", must_ignore],
                cwd=REPO_ROOT,
                env=git_env,
                check=False,
            )
            assert proc.returncode == 0, f"Sensitive path {must_ignore!r} must be gitignored"
