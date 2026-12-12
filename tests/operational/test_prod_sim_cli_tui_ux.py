# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Production UX and adversarial simulations for CLI, App Wiring, and Textual TUI."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from contextlib import ExitStack
from importlib import resources
from pathlib import Path
from types import SimpleNamespace

import duckdb
import pytest
from textual.widgets import Button, DataTable, Input, Static, TabbedContent

from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.cli.args import get_args
from vulnparse_pin.cli.commands import _stream_files_to_db
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import RunContext
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.main import main
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run, list_runs
from vulnparse_pin.ui.app import DeferralModal, VppApp
from vulnparse_pin.utils.logger import LoggerWrapper


@pytest.fixture(autouse=True)
def _isolated_xdg_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    xdg_data = tmp_path / "xdg_data"
    xdg_data.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def _subprocess_env(tmp_path: Path) -> dict[str, str]:
    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root / "src")
    env["XDG_DATA_HOME"] = str(tmp_path / "xdg_data")
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg_config")
    env["XDG_CACHE_HOME"] = str(tmp_path / "xdg_cache")
    return env


def _seed_hostile_tui_db(db_path: Path) -> None:
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-[red]\x1b[31m1[/]\x00", profile="default\x1b[0m", overwrite=True)
        db.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address,
                inventory_status, internet_facing, owner
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-[red]\x1b[31m1[/]\x00",
                "asset-1",
                "host=[bold][[/]evil\x1b[31m",
                "[/][red]web-01\x1b]0;pwned\x07\x00",
                "192.0.2.10",
                "unmatched_shadow",
                True,
                "[onclick=evil]owner\x9b31m\x00",
            ],
        )
        db.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve, cves_json, cwes_json,
                title, scanner_severity, source_format
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-[red]\x1b[31m1[/]\x00",
                "f-hostile-1",
                "asset-1",
                "cve_threat",
                "CVE-2024-[/][red]",
                json.dumps(["CVE-2024-[/][red]"]),
                json.dumps(["CWE-[bold][79[/]"]),
                "[/invalid][red][bold][onclick=alert(1)]XSS\x1b[31mRED\x1b[0m\x00\r\nLINE2",
                "Critical\x1b[2J",
                "nessus-xml\x00",
            ],
        )
        db.execute(
            """
            INSERT INTO finding_evidence (
                run_id, finding_id, evidence_idx, source_format, scanner_sig,
                raw_severity, raw_cvss, raw_location, evidence_excerpt
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-[red]\x1b[31m1[/]\x00",
                "f-hostile-1",
                0,
                "sarif-[/]",
                "rule-[red]\x1b[31m1[/]",
                "HIGH\x07",
                9.8,
                "/app/[bold][/]\x1b[31m\x00",
                "excerpt [/][red]\x1b]8;;https://evil.test\x07click\x1b]8;;\x07\x00",
            ],
        )
        db.execute(
            """
            INSERT INTO scores (
                run_id, finding_id, asset_id, scoring_track, raw_risk_score,
                operational_score, risk_band, score_trace_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-[red]\x1b[31m1[/]\x00",
                "f-hostile-1",
                "asset-1",
                "cve_threat",
                12.5,
                9.8,
                "Critical",
                json.dumps(
                    {
                        "scoring_track": "cve_threat",
                        "breakdown": {"[/]key\x1b[31m": "[red]val\x00"},
                        "aci_capabilities": ["cap-[/][red]\x1b[31m"],
                    }
                ),
            ],
        )
        db.execute(
            """
            INSERT INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat, ssvc_action,
                sla_bucket, sla_days, decision_status, decision_id,
                rationale_summary, assumed_state_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                "run-[red]\x1b[31m1[/]\x00",
                "f-hostile-1",
                "asset-1",
                "default",
                "P1",
                "OAL-1",
                "Act",
                "3-day[/]\x1b[31m",
                3,
                "deferred_invalidated[/]",
                "dec-[bold][",
                "Rationale [/][red]\x1b[31m\x00",
                json.dumps({"ssvc_path": "Act/[/]\x1b[31m"}),
            ],
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("term_size", [(80, 24), (120, 40)])
async def test_tui_rich_markup_and_terminal_control_injection_safe(
    tmp_path: Path, term_size: tuple[int, int]
) -> None:
    db_path = tmp_path / "hostile.vpp.db"
    _seed_hostile_tui_db(db_path)

    app = VppApp(db_path=db_path, page_size=10)
    async with app.run_test(size=term_size) as pilot:
        await pilot.pause()

        # Verify DataTable rendered without MarkupError and stripped terminal control bytes
        table = app.query_one("#findings-table", DataTable)
        assert table.row_count == 1

        svg = app.export_screenshot()
        assert "\x1b" not in svg
        assert "\x00" not in svg
        assert "\x07" not in svg
        assert "\x9b" not in svg

        inspector_text = str(app.query_one("#finding-inspector", Static).render())
        assert "[/invalid][red][bold][onclick=alert(1)]XSS" in inspector_text
        assert "Rationale [/][red]" in inspector_text
        for ctrl in ("\x1b", "\x00", "\x07", "\x9b"):
            assert ctrl not in inspector_text
            assert ctrl not in str(app.query_one("#kpi-banner", Static).render())
            assert ctrl not in str(app.query_one("#filter-bar", Static).render())

        # Search containing Rich markup & ANSI sequences doesn't crash
        await pilot.press("/")
        await pilot.pause()
        search_inp = app.query_one("#search-input", Input)
        search_inp.value = "[/][red]\x1b[31mNO_MATCH"
        await pilot.press("enter")
        await pilot.pause()
        filter_bar = str(app.query_one("#filter-bar", Static).render())
        assert "\x1b" not in filter_bar
        assert "[/][red]" in filter_bar

        # Clear filter, test DeferralModal error with [/] and ANSI sequences + 80x24 layout
        await pilot.press("0")
        await pilot.pause()
        await pilot.press("f")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)

        save_btn = app.screen.query_one("#defer-save", Button)
        assert save_btn.region.y + save_btn.region.height <= term_size[1]

        app.screen.query_one("#defer-rationale", Input).value = "Safe rationale [/][red]\x1b[31m"
        app.screen.query_one("#defer-owner", Input).value = "owner@acme.test"
        app.screen.query_one("#defer-expires", Input).value = "[/][red]\x1b[31m"
        await pilot.click("#defer-save")
        await pilot.pause()
        assert isinstance(app.screen, DeferralModal)
        err_text = str(app.screen.query_one("#defer-error", Static).render())
        assert "YYYY-MM-DD" in err_text


@pytest.mark.asyncio
async def test_tui_ux_edge_cases_corrupt_zero_byte_empty_pagination_and_readonly_defer(
    tmp_path: Path,
) -> None:
    # 1. Nonexistent DB
    missing_app = VppApp(db_path=tmp_path / "missing.vpp.db")
    async with missing_app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert "Workspace unavailable" in str(missing_app.query_one("#kpi-banner", Static).render())

    # 2. 0-byte DB file must not crash VppApp
    zero_db = tmp_path / "zero.vpp.db"
    zero_db.write_bytes(b"")
    zero_app = VppApp(db_path=zero_db)
    async with zero_app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert zero_app.is_running
        assert "Workspace unavailable" in str(zero_app.query_one("#kpi-banner", Static).render())
        assert "[ERR]" in zero_app.last_status_message

    # 3. Corrupt DB file must not crash VppApp
    corrupt_db = tmp_path / "corrupt.vpp.db"
    corrupt_db.write_bytes(b"NOT_DUCKDB_BYTES_\x00\xff")
    corrupt_app = VppApp(db_path=corrupt_db)
    async with corrupt_app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert corrupt_app.is_running
        assert "[ERR]" in corrupt_app.last_status_message

    # 4. 0-run valid DB
    zero_run_db = tmp_path / "zero_runs.vpp.db"
    with VppDatabase(zero_run_db):
        pass
    zr_app = VppApp(db_path=zero_run_db)
    async with zr_app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        assert "0 runs recorded" in str(zr_app.query_one("#kpi-banner", Static).render())
        await pilot.press("r")
        await pilot.pause()
        assert "Only 0 runs recorded" in zr_app.last_status_message
        await pilot.press("d")
        await pilot.pause()
        assert zr_app.query_one("#main-tabs", TabbedContent).active == "tab-diff"

    # 5. 1-run DB with malformed decisions.yaml, rapid [/] bounds, 0-row e/E/f/i, read-only defer target
    one_run_db = tmp_path / "one_run.vpp.db"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        assert (
            main(
                [
                    "scan",
                    str(demo_dir / "demo_baseline.nessus"),
                    "--db",
                    str(one_run_db),
                    "--offline",
                    "--kev-feed",
                    str(demo_dir / "intel_snapshot" / "kev.json"),
                    "--epss-feed",
                    str(demo_dir / "intel_snapshot" / "epss.csv"),
                    "--nvd",
                    str(demo_dir / "intel_snapshot" / "nvd.json"),
                    "--run-id",
                    "solo-run",
                ]
            )
            == 0
        )

    bad_yaml = tmp_path / "bad_decisions.yaml"
    bad_yaml.write_text("rules: [unclosed", encoding="utf-8")

    # Pass a directory as decisions_path so DeferralModal save hits an I/O write failure cleanly
    dir_as_decisions = tmp_path / "decisions_dir"
    dir_as_decisions.mkdir()

    app_bad_yaml = VppApp(
        db_path=one_run_db,
        run_id="nonexistent-explicit-run",
        decisions_path=bad_yaml,
        output_dir=tmp_path / "out",
        page_size=2,
    )
    async with app_bad_yaml.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert app_bad_yaml.is_running
        assert app_bad_yaml.run_id == "solo-run"

        # 1-run DB pressing 'd' and 'r'
        await pilot.press("r")
        await pilot.pause()
        assert "Only 1 run recorded" in app_bad_yaml.last_status_message
        await pilot.press("d")
        await pilot.pause()
        assert "requires at least 2 runs" in str(app_bad_yaml.query_one("#diff-panel", Static).render())
        await pilot.press("d")
        await pilot.pause()

        # Rapid pagination bounds '[' and ']'
        for _ in range(10):
            await pilot.press("[")
        await pilot.pause()
        assert app_bad_yaml.page_offset == 0
        for _ in range(25):
            await pilot.press("]")
        await pilot.pause()
        assert app_bad_yaml.page_offset < app_bad_yaml.total_filtered
        for _ in range(25):
            await pilot.press("[")
        await pilot.pause()
        assert app_bad_yaml.page_offset == 0

        # Filter returning 0 rows -> test e, E, f, i
        await pilot.press("/")
        app_bad_yaml.query_one("#search-input", Input).value = "DOES_NOT_EXIST_999"
        await pilot.press("enter")
        await pilot.pause()
        assert app_bad_yaml.total_filtered == 0

        await pilot.press("e")
        await pilot.pause()
        assert "[WARN] No finding selected" in app_bad_yaml.last_status_message

        await pilot.press("f")
        await pilot.pause()
        assert "[WARN] Select a finding first" in app_bad_yaml.last_status_message
        assert not isinstance(app_bad_yaml.screen, DeferralModal)

        await pilot.press("i")
        await pilot.pause()
        assert app_bad_yaml.focused is app_bad_yaml.query_one("#inspector-scroll")
        await pilot.press("escape")
        await pilot.pause()
        assert app_bad_yaml.focused is app_bad_yaml.query_one("#findings-table")

        await pilot.press("E")
        await pilot.pause()
        assert "[OK] Exported run" in app_bad_yaml.last_status_message

    # DeferralModal failure when decisions.yaml cannot be written (symlink target rejected fail-closed)
    sym_target = tmp_path / "real_fail_decisions.yaml"
    sym_target.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    sym_fail_decisions = tmp_path / "sym_fail_decisions.yaml"
    sym_fail_decisions.symlink_to(sym_target)
    app_fail_defer = VppApp(
        db_path=one_run_db,
        run_id="solo-run",
        decisions_path=sym_fail_decisions,
        output_dir=tmp_path / "out2",
        page_size=10,
    )
    async with app_fail_defer.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await pilot.press("f")
        await pilot.pause()
        assert isinstance(app_fail_defer.screen, DeferralModal)
        app_fail_defer.screen.query_one("#defer-rationale", Input).value = "Need write error test"
        app_fail_defer.screen.query_one("#defer-owner", Input).value = "ops@acme.test"
        await pilot.click("#defer-save")
        await pilot.pause()
        assert app_fail_defer.is_running
        assert "[ERR] Failed to save deferral:" in app_fail_defer.last_status_message


def test_cli_stdout_purity_sigpipe_and_debug_path_policy_all_subcommands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _subprocess_env(tmp_path)

    # 1. intel status --json stdout purity & no spurious NVD disabled warning on stderr
    proc_json = subprocess.run(
        [sys.executable, "-m", "vulnparse_pin.main", "intel", "status", "--json", "--portable", "--log-level", "DEBUG"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_json.returncode == 0
    payload = json.loads(proc_json.stdout)
    assert {"nvd", "epss", "kev", "exploit_db", "ghsa", "osv"}.issubset(payload.keys())
    assert "NVD Cache is disabled" not in proc_json.stderr

    # 2. SIGPIPE / BrokenPipeError handling on vpp --help | true and scan --help | head -n 1
    proc_pipe_true = subprocess.run(
        ["bash", "-c", f"{sys.executable} -m vulnparse_pin.main --help | true"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pipe_true.returncode == 0
    assert "BrokenPipeError" not in proc_pipe_true.stderr
    assert "Traceback" not in proc_pipe_true.stderr

    proc_pipe_head = subprocess.run(
        ["bash", "-c", f"{sys.executable} -m vulnparse_pin.main scan --help | head -n 1"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pipe_head.returncode == 0
    assert proc_pipe_head.stdout.startswith("usage: vpp scan")
    assert "BrokenPipeError" not in proc_pipe_head.stderr

    # 3. --debug-path-policy exits 0 cleanly across all 8 subcommands without creating DB/artifacts
    dummy_rm = tmp_path / "dummy_rm.json"
    dummy_rm.write_text("{}", encoding="utf-8")
    missing_db = tmp_path / "should_not_be_checked.db"
    subcmd_cases = [
        ["scan", "--debug-path-policy"],
        ["demo", "--debug-path-policy", "--db", str(missing_db)],
        ["diff", "--debug-path-policy", "--db", str(missing_db)],
        ["ui", "--debug-path-policy", "--db", str(missing_db)],
        ["export", "--format", "json", "--debug-path-policy", "--db", str(missing_db)],
        ["export", "--debug-path-policy", "--db", str(missing_db)],
        ["verify", str(dummy_rm), "--debug-path-policy"],
        ["verify", "--debug-path-policy"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--debug-path-policy"],
        ["defer", "--debug-path-policy"],
        ["intel", "status", "--debug-path-policy"],
    ]
    for argv in subcmd_cases:
        capsys.readouterr()
        rc = main(argv)
        captured = capsys.readouterr()
        assert rc == 0, f"--debug-path-policy failed for {argv}"
        assert "Path policy:" in (captured.out + captured.err), f"Missing path policy output for {argv}"
    assert not missing_db.exists()


def test_cli_flag_edge_cases_and_legacy_shim_validation(tmp_path: Path) -> None:
    scan_file = tmp_path / "s.nessus"
    scan_file.write_text("<NessusClientData_v2/>", encoding="utf-8")

    bad_arg_cases = [
        ["scan", str(scan_file), "--min-ingestion-confidence", "nan"],
        ["scan", str(scan_file), "--min-ingestion-confidence", "-0.1"],
        ["scan", str(scan_file), "--min-ingestion-confidence", "1.1"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--max-epss", "-0.01"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--max-epss", "1.5"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--max-epss", "nan"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--max-epss-percentile", "2.0"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--max-cvss", "10.5"],
        ["defer", "--asset", "*", "--id", "CVE-2024-1", "--status", "deferred", "--rationale", "r", "--owner", "o", "--expires", "2026-02-30"],
        ["export", "--format", "csv", "--finding-id", "f1"],
        ["intel", "sync", "--json"],
        ["--verify-runmanifest", "--portable"],
    ]
    for argv in bad_arg_cases:
        with pytest.raises(SystemExit) as exc:
            get_args(argv)
        assert exc.value.code == 2, f"Expected exit 2 for {argv}"

    # Mismatched file vs non-file or --re-enrich + files in diff
    other_file = tmp_path / "s2.nessus"
    other_file.write_text("<NessusClientData_v2/>", encoding="utf-8")
    assert main(["diff", str(scan_file), str(tmp_path / "does_not_exist.nessus")]) == 2
    assert main(["diff", str(scan_file), str(other_file), "--re-enrich"]) == 2


def test_cli_clean_errors_no_tracebacks_and_no_orphan_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = _subprocess_env(tmp_path)
    zero_db = tmp_path / "zero.vpp.db"
    zero_db.write_bytes(b"")

    # 1. Subprocess vpp ui on 0-byte DB must exit 1 with clean [ERROR], no Textual traceback!
    proc_ui_zero = subprocess.run(
        [sys.executable, "-m", "vulnparse_pin.main", "ui", "--db", str(zero_db)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ui_zero.returncode == 1
    assert "[ERROR]" in proc_ui_zero.stderr
    assert "Traceback (most recent call last)" not in proc_ui_zero.stderr

    # 2. Locked DuckDB across scan/export/diff/ui returns clean exit 1 without traceback
    seeded_db = tmp_path / "seeded.vpp.db"
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        assert (
            main(
                [
                    "scan",
                    str(demo_dir / "demo_baseline.nessus"),
                    "--db",
                    str(seeded_db),
                    "--offline",
                    "--kev-feed",
                    str(demo_dir / "intel_snapshot" / "kev.json"),
                    "--epss-feed",
                    str(demo_dir / "intel_snapshot" / "epss.csv"),
                    "--nvd",
                    str(demo_dir / "intel_snapshot" / "nvd.json"),
                    "--run-id",
                    "base-run",
                ]
            )
            == 0
        )

    # Unknown --run-id on ui and export exits 1 cleanly
    capsys.readouterr()
    assert main(["ui", "--db", str(seeded_db), "--run-id", "unknown-run"]) == 1
    assert "does not exist" in capsys.readouterr().err
    assert main(["export", "--db", str(seeded_db), "--run-id", "unknown-run", "--format", "json"]) == 1
    assert "does not exist" in capsys.readouterr().err

    # Missing template dir template on export exits 1 cleanly with VppError
    empty_tpl_dir = tmp_path / "empty_tpl"
    empty_tpl_dir.mkdir()
    missing_tpl_rc = main(
        [
            "export",
            "--db",
            str(seeded_db),
            "--run-id",
            "base-run",
            "--format",
            "dossier-md",
            "--template-dir",
            str(empty_tpl_dir),
        ]
    )
    # ChoiceLoader falls back to packaged templates when custom dir lacks file; unknown finding_id fails cleanly
    assert missing_tpl_rc == 0
    assert (
        main(
            [
                "export",
                "--db",
                str(seeded_db),
                "--run-id",
                "base-run",
                "--format",
                "dossier-md",
                "--finding-id",
                "no-such-fid",
            ]
        )
        == 1
    )

    # 3. Double-error suppression check on export --no-csv-sanitize without confirm
    capsys.readouterr()
    rc_unsafe = main(["export", "--db", str(seeded_db), "--format", "csv", "--no-csv-sanitize"])
    err_unsafe = capsys.readouterr().err
    assert rc_unsafe == 2
    assert err_unsafe.count("[ERROR]") == 1

    # 4. vpp defer --db <zero_db> must NOT mutate decisions.yaml when DB open fails
    decisions_file = tmp_path / "decisions.yaml"
    decisions_file.write_text("schema_version: '1.0'\nrules: []\n", encoding="utf-8")
    before_dec = decisions_file.read_text(encoding="utf-8")
    assert (
        main(
            [
                "defer",
                "--asset",
                "*",
                "--id",
                "CVE-2024-1",
                "--status",
                "deferred",
                "--rationale",
                "Should not persist on bad db",
                "--owner",
                "ops@acme.test",
                "--decisions",
                str(decisions_file),
                "--db",
                str(zero_db),
            ]
        )
        == 1
    )
    assert decisions_file.read_text(encoding="utf-8") == before_dec

    # 5. vpp scan --baseline-run-id <missing> must exit 1 and NOT leave an orphan run in DB
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        rc_bad_base = main(
            [
                "scan",
                str(demo_dir / "demo_baseline.nessus"),
                "--db",
                str(seeded_db),
                "--offline",
                "--kev-feed",
                str(demo_dir / "intel_snapshot" / "kev.json"),
                "--epss-feed",
                str(demo_dir / "intel_snapshot" / "epss.csv"),
                "--nvd",
                str(demo_dir / "intel_snapshot" / "nvd.json"),
                "--run-id",
                "orphan-candidate",
                "--baseline-run-id",
                "missing-baseline-id",
            ]
        )
    assert rc_bad_base == 1
    with VppDatabase(seeded_db, read_only=True) as db:
        run_ids = [r["run_id"] for r in list_runs(db)]
    assert run_ids == ["base-run"]

    # 6. Locked DuckDB subprocess test for ui and export
    locker = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import duckdb, sys; c = duckdb.connect({str(seeded_db)!r}); print('LOCKED', flush=True); sys.stdin.read()",
        ],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert locker.stdout is not None
        assert locker.stdout.readline().strip() == "LOCKED"
        proc_locked_ui = subprocess.run(
            [sys.executable, "-m", "vulnparse_pin.main", "ui", "--db", str(seeded_db)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_locked_ui.returncode == 1
        assert "Traceback (most recent call last)" not in proc_locked_ui.stderr
    finally:
        if locker.stdin is not None:
            try:
                locker.stdin.close()
            except OSError:
                pass
        locker.terminate()
        locker.wait()


def test_cross_seam_re_enrich_preserves_stored_intel_multifile_sum_kev_null_and_relocated_verify(
    tmp_path: Path,
) -> None:
    # 1. Demo followed by diff --re-enrich with cold XDG cache preserves KEV invalidation
    demo_db = tmp_path / "demo.vpp.db"
    demo_out = tmp_path / "demo_out_orig"
    assert main(["demo", "--db", str(demo_db), "--output-dir", str(demo_out), "--no-ui"]) == 0

    re_diff_json = tmp_path / "re_enrich_diff.json"
    rc_re = main(
        [
            "diff",
            "demo-baseline",
            "demo-current",
            "--db",
            str(demo_db),
            "--re-enrich",
            "--fail-on",
            "stale-assumption",
            "--output-json",
            str(re_diff_json),
        ]
    )
    assert rc_re == 2
    diff_payload = json.loads(re_diff_json.read_text(encoding="utf-8"))
    assert diff_payload["summary"]["invalidated_assumptions"] >= 1
    assert diff_payload["summary"]["threat_intel_escalated"] >= 1

    # 2. Relocated output bundle verification works cleanly & detects tampering
    reloc_out = tmp_path / "demo_out_relocated"
    shutil.copytree(demo_out, reloc_out)
    shutil.rmtree(demo_out)
    assert main(["verify", str(reloc_out / "runmanifest.json")]) == 0

    # Tamper relocated dossier.md -> verify must fail (exit 1)
    (reloc_out / "dossier.md").write_text("tampered content", encoding="utf-8")
    assert main(["verify", str(reloc_out / "runmanifest.json")]) == 1

    # 3. _stream_files_to_db sums raw_findings_ingested across multiple files
    logger = LoggerWrapper(str(tmp_path / "stream.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=False,
    )
    ctx = RunContext(paths=AppPaths.resolve(portable=True), pfh=pfh, logger=logger)
    with ExitStack() as stack:
        demo_dir = stack.enter_context(resources.as_file(resources.files("vulnparse_pin.resources.demo")))
        f1 = tmp_path / "demo_trivy.sarif"
        f2 = tmp_path / "demo_nuclei.jsonl"
        shutil.copy2(demo_dir / "demo_trivy.sarif", f1)
        shutil.copy2(demo_dir / "demo_nuclei.jsonl", f2)

        multi_db = tmp_path / "multi_sum.vpp.db"
        with VppDatabase(multi_db) as db:
            ensure_run(db, "r-sum", profile="default")
            stats1 = _stream_files_to_db(ctx, SchemaDetector(PARSER_SPECS), db, "r-sum", [f1])
            ensure_run(db, "r-sum-2", profile="default")
            stats2 = _stream_files_to_db(ctx, SchemaDetector(PARSER_SPECS), db, "r-sum-2", [f2])
            ensure_run(db, "r-sum-both", profile="default")
            stats_both = _stream_files_to_db(ctx, SchemaDetector(PARSER_SPECS), db, "r-sum-both", [f1, f2])
            assert stats_both["raw_findings_ingested"] == (
                stats1["raw_findings_ingested"] + stats2["raw_findings_ingested"]
            )

            # 4. populate_enrichment_snapshots writes NULL (not 'false') for kev_ransomware on non-KEV CVEs
            populate_enrichment_snapshots(
                db,
                "r-sum",
                ctx,
                {"epss_data": {"CVE-2024-0001": 0.1}, "kev_data": {}},
                target_cves={"CVE-2024-0001"},
            )
            kr_row = db.execute(
                "SELECT kev_ransomware FROM enrichment_snapshots WHERE run_id = 'r-sum' AND cve_id = 'CVE-2024-0001'"
            ).fetchone()
            assert kr_row is not None
            assert kr_row[0] is None
