# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""End-to-end CLI integration tests for vpp assets, vpp simulate, vpp gui, vpp demo --gui, and simulator-html."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest

from vulnparse_pin.cli.args import SUBCOMMANDS, _VALUE_TAKING_FLAGS, build_parser, get_args
from vulnparse_pin.main import main as cli_main


@pytest.fixture(autouse=True)
def _isolated_xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg_data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg_config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg_cache"))


def test_subcommand_registry_parity_and_debug_path_policy() -> None:
    _, subparsers_map = build_parser()
    assert SUBCOMMANDS == set(subparsers_map.keys())
    missing_value_flags = set()
    for sub, subparser in subparsers_map.items():
        for action in subparser._actions:
            if action.option_strings and action.nargs not in (0, "?"):
                for opt in action.option_strings:
                    if opt not in _VALUE_TAKING_FLAGS:
                        missing_value_flags.add((sub, opt))
    assert not missing_value_flags, f"Missing flags in _VALUE_TAKING_FLAGS: {sorted(missing_value_flags)}"
    for expected in ("assets", "simulate", "gui"):
        assert expected in SUBCOMMANDS
        assert cli_main([expected, "--debug-path-policy"]) == 0


def test_cli_assets_compile_merge_audit_and_bootstrap_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "demo.db"
    out_dir = tmp_path / "demo_out"
    assert cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--profile", "bod-26-04", "--no-ui"]) == 0
    assert (out_dir / "remediation_simulator.html").is_file()
    sim_html = (out_dir / "remediation_simulator.html").read_text(encoding="utf-8")
    assert 'id="vpp-sim-snapshot"' in sim_html
    assert "http://" not in sim_html and "https://" not in sim_html
    assert "innerHTML" not in sim_html
    capsys.readouterr()

    # 1. Compile AWS EC2 + CSV exports into assets.yaml
    aws_file = tmp_path / "ec2.json"
    aws_file.write_text(
        json.dumps(
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-0abc123",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.0.1.10",
                                "PublicIpAddress": "198.51.100.77",
                                "Tags": [
                                    {"Key": "Name", "Value": "edge-gw-01"},
                                    {"Key": "Owner", "Value": "platform-sec"},
                                    {"Key": "Criticality", "Value": "critical"},
                                ],
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    compiled_path = tmp_path / "compiled_assets.yaml"
    rc_comp = cli_main(
        [
            "assets",
            "compile",
            str(aws_file),
            "--source",
            "auto",
            "--output",
            str(compiled_path),
            "--json",
            "--portable",
        ]
    )
    assert rc_comp == 0
    comp_payload = json.loads(capsys.readouterr().out)
    assert comp_payload["rule_count"] == 1
    assert compiled_path.is_file()

    # 2. Audit compiled_assets.yaml against demo.db (demo has shadow host 198.51.100.88 -> --fail-on shadow exits 2)
    audit_md = tmp_path / "assets_audit.md"
    rc_audit = cli_main(
        [
            "assets",
            "audit",
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--assets",
            str(compiled_path),
            "--output-md",
            str(audit_md),
            "--fail-on",
            "shadow",
            "--json",
            "--portable",
        ]
    )
    assert rc_audit == 2
    audit_payload = json.loads(capsys.readouterr().out)
    assert audit_payload["shadow_assets_count"] >= 1
    assert audit_md.is_file()

    # 3. Bootstrap shadow stubs & merge cleanly into compiled_assets.yaml
    merged_path = tmp_path / "merged_assets.yaml"
    rc_boot = cli_main(
        [
            "assets",
            "bootstrap",
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--merge",
            str(compiled_path),
            "--output",
            str(merged_path),
            "--json",
            "--portable",
        ]
    )
    assert rc_boot == 0
    boot_payload = json.loads(capsys.readouterr().out)
    assert boot_payload["rule_count"] >= 2
    assert "vpp_review_required" in merged_path.read_text(encoding="utf-8")


def test_cli_simulate_and_export_simulator_html(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "demo.db"
    out_dir = tmp_path / "demo_out"
    assert cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--profile", "bod-26-04", "--no-ui"]) == 0
    capsys.readouterr()

    md_out = tmp_path / "sim_qbr.md"
    json_out = tmp_path / "sim_qbr.json"
    html_out = tmp_path / "sim_qbr.html"
    rc_sim = cli_main(
        [
            "simulate",
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--goal",
            "clear-kev",
            "--output-md",
            str(md_out),
            "--output-json",
            str(json_out),
            "--output-html",
            str(html_out),
            "--json",
            "--portable",
        ]
    )
    assert rc_sim == 0
    sim_out = json.loads(capsys.readouterr().out)
    assert sim_out["goal_summary"]["goal"] == "clear-kev"
    assert sim_out["before"]["finding_count"] > 0
    assert md_out.is_file() and "Counterfactual Remediation Simulation" in md_out.read_text(encoding="utf-8")
    assert json_out.is_file()
    assert html_out.is_file() and 'id="vpp-sim-snapshot"' in html_out.read_text(encoding="utf-8")

    # Export standalone simulator-html via vpp export
    exp_html = tmp_path / "exported_sim.html"
    rc_exp = cli_main(
        [
            "export",
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--format",
            "simulator-html",
            "--output",
            str(exp_html),
            "--portable",
        ]
    )
    assert rc_exp == 0
    exp_text = exp_html.read_text(encoding="utf-8")
    assert "http://" not in exp_text and "https://" not in exp_text
    assert "innerHTML" not in exp_text


def test_cli_gui_and_demo_gui_wiring_and_security_gates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vulnparse_pin.ui.gui_server as gui_mod

    db_path = tmp_path / "demo.db"
    out_dir = tmp_path / "demo_out"

    # --gui + --no-ui rejected by parser
    with pytest.raises(SystemExit) as exc_conf:
        get_args(["demo", "--gui", "--no-ui"])
    assert exc_conf.value.code == 2

    # Mock serve_gui so headless test verifies full CLI -> GuiServerConfig handoff
    captured: Dict[str, Any] = {}

    def _fake_serve_gui(config: Any, **kwargs: Any) -> int:
        captured["config"] = config
        captured["kwargs"] = kwargs
        return 0

    monkeypatch.setattr(gui_mod, "serve_gui", _fake_serve_gui)

    rc_demo_gui = cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--gui", "--portable"])
    assert rc_demo_gui == 0
    assert captured["config"].db_path.resolve() == db_path.resolve()
    assert captured["config"].allow_write is False
    assert captured["kwargs"]["host"] == "127.0.0.1"

    # vpp gui refuses non-loopback bind without --auth-token-env
    rc_bad_host = cli_main(["gui", "--db", str(db_path), "--host", "0.0.0.0", "--no-open", "--portable"])
    assert rc_bad_host == 1

    # vpp gui rejects symlinked --decisions and malformed --assets YAML eagerly before opening
    sym_dec = tmp_path / "sym_dec.yaml"
    real_dec = tmp_path / "real_dec.yaml"
    real_dec.write_text("version: v2\ndecisions: []\n", encoding="utf-8")
    sym_dec.symlink_to(real_dec)
    rc_sym = cli_main(["gui", "--db", str(db_path), "--decisions", str(sym_dec), "--no-open", "--portable"])
    assert rc_sym == 1

    bad_assets = tmp_path / "bad_assets.yaml"
    bad_assets.write_text("version: v2\nrules:\n  - id: '   '\n", encoding="utf-8")
    rc_bad_assets = cli_main(["gui", "--db", str(db_path), "--assets", str(bad_assets), "--no-open", "--portable"])
    assert rc_bad_assets == 1

    # vpp gui rejects symlinked --template-dir fail-closed
    real_tpl = tmp_path / "tpl_real"
    real_tpl.mkdir()
    sym_tpl = tmp_path / "tpl_sym"
    sym_tpl.symlink_to(real_tpl)
    rc_sym_tpl = cli_main(["gui", "--db", str(db_path), "--template-dir", str(sym_tpl), "--no-open", "--portable"])
    assert rc_sym_tpl == 1

    # vpp assets audit/bootstrap reject unexpected positional inputs
    for bad_action in ("audit", "bootstrap"):
        with pytest.raises(SystemExit) as exc_pos:
            get_args(["assets", bad_action, "unexpected.json"])
        assert exc_pos.value.code == 2

    # vpp assets compile rejects symlinked --merge target
    real_merge = tmp_path / "real_merge.yaml"
    real_merge.write_text("version: v2\nrules: []\n", encoding="utf-8")
    sym_merge = tmp_path / "sym_merge.yaml"
    sym_merge.symlink_to(real_merge)
    csv_in = tmp_path / "hosts.csv"
    csv_in.write_text("hostname,ip\nweb01.example.internal,10.0.0.5\n", encoding="utf-8")
    rc_sym_merge = cli_main(
        ["assets", "compile", str(csv_in), "--merge", str(sym_merge), "--portable"]
    )
    assert rc_sym_merge == 1


def test_cli_defer_atomic_rollback_on_unexpected_runtime_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import vulnparse_pin.cli.commands as cmd_mod
    from vulnparse_pin.storage.db import VppDatabase

    db_path = tmp_path / "demo.db"
    out_dir = tmp_path / "demo_out"
    assert cli_main(["demo", "--db", str(db_path), "--output-dir", str(out_dir), "--profile", "bod-26-04", "--no-ui"]) == 0

    dec_path = tmp_path / "decisions.yaml"
    orig_yaml = "version: v2\ndecisions: []\n"
    dec_path.write_text(orig_yaml, encoding="utf-8")

    with VppDatabase(db_path, read_only=True) as db:
        orig_ledger = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'demo-current'"
        ).fetchone()[0]

    def _boom_remediation(_self: Any, _ctx: Any) -> Any:
        raise RuntimeError("injected unexpected CLI defer failure")

    monkeypatch.setattr(cmd_mod.RemediationPass, "run", _boom_remediation)

    rc = cli_main(
        [
            "defer",
            "--db",
            str(db_path),
            "--run-id",
            "demo-current",
            "--decisions",
            str(dec_path),
            "--asset",
            "edge-gw.demo.local",
            "--id",
            "CVE-2024-88888",
            "--status",
            "deferred",
            "--rationale",
            "Must roll back decisions.yaml and DuckDB on RuntimeError",
            "--owner",
            "secops",
            "--portable",
        ]
    )
    assert rc == 1
    assert dec_path.read_text(encoding="utf-8") == orig_yaml
    with VppDatabase(db_path, read_only=True) as db:
        after_ledger = db.execute(
            "SELECT COUNT(*) FROM ledger_events WHERE run_id = 'demo-current'"
        ).fetchone()[0]
    assert after_ledger == orig_ledger
