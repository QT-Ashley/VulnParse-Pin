# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

from datetime import datetime, timezone
import math
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from typing import Any, Dict, List

import duckdb
import pytest

from vulnparse_pin.core.assets_context import (
    AssetContextMatcher,
    DecisionsRegistry,
    upsert_decision,
)
from vulnparse_pin.core.config_validator import validate_webhook_https_url
from vulnparse_pin.core.diff_engine import (
    DiffEngine,
    clone_run_for_re_enrichment,
    evaluate_fail_gate,
    resolve_re_enrich_run_ids,
    resolve_run_ids,
)
from vulnparse_pin.core.passes.ACI.aci_pass import ACIV2Pass
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass, _epss_v5_points
from vulnparse_pin.core.passes.Summary.summary_pass import SummaryV2Pass
from vulnparse_pin.core.passes.TopN.topn_pass import TopNV2Pass
from vulnparse_pin.core.passes.Triage.triage_pass import TriageDecisionPass
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import (
    delete_run,
    ensure_run,
    get_finding_detail,
    get_run_summary_counts,
    ingest_normalized_batches,
    list_runs,
    query_findings_page,
    upsert_enrichment_snapshots,
    upsert_scores,
    upsert_triage_decisions,
)
from vulnparse_pin.utils.cvss_utils import (
    compute_cvss_base_score,
    detect_cvss_exact_version,
    resolve_effective_cvss_fields,
)


class _NullLogger:
    def info(self, *a: Any, **k: Any) -> None:
        pass

    def debug(self, *a: Any, **k: Any) -> None:
        pass

    def warning(self, *a: Any, **k: Any) -> None:
        pass

    def error(self, *a: Any, **k: Any) -> None:
        pass


def _make_v2_ctx(
    db: VppDatabase,
    run_id: str,
    *,
    profile: str = "default",
    decisions_registry: Any = None,
) -> SimpleNamespace:
    services = SimpleNamespace(
        db=db,
        run_id=run_id,
        ledger=None,
        profile=profile,
        decisions_registry=decisions_registry,
    )
    return SimpleNamespace(
        db=db,
        run_id=run_id,
        logger=_NullLogger(),
        services=services,
        profile=profile,
        decisions_registry=decisions_registry,
    )


def _rec(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "ip_address": "10.0.1.10",
        "hostname": "app-01.corp.local",
        "target_uri": None,
        "image_or_repo": None,
        "os": "Ubuntu 24.04",
        "asset_metadata": {"open_ports": [443]},
        "source_format": "nessus-xml",
        "scanner_sig": "nessus:1001",
        "title": "Sample Finding",
        "description": "Description",
        "solution": "Patch",
        "plugin_output": "Output",
        "severity": "High",
        "cves": ["CVE-2024-1000"],
        "cwes": ["CWE-79"],
        "ghsa_ids": [],
        "affected_port": 443,
        "protocol": "tcp",
        "service_name": "https",
        "location_uri": None,
        "line_number": None,
        "package_purl": None,
        "scanner_cvss_score": 7.5,
        "scanner_cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "detection_mode": "credentialed_host",
        "fidelity_tier": "high",
        "ingestion_confidence": 0.95,
        "references": [],
        "tags": [],
        "exploit_evidence": False,
        "raw_evidence_excerpt": "excerpt",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# 1. DuckDB Storage, Concurrency, Symlinks, Dedup & Query Edge Cases
# ---------------------------------------------------------------------------


def test_duckdb_concurrency_symlinks_wal_and_nonregular_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "ws.vpp.db"
    with VppDatabase(db_path) as db:
        ensure_run(db, "run-1")
        # In-process RW + RO lock conflict raises ConnectionException cleanly
        with pytest.raises(duckdb.ConnectionException):
            VppDatabase(db_path, read_only=True)

        # Cross-process RO while RW holds file lock fails with IOException cleanly
        src_dir = str((Path(__file__).resolve().parents[2] / "src"))
        probe_code = (
            f"import sys; sys.path.insert(0, {src_dir!r}); "
            "from vulnparse_pin.storage.db import VppDatabase; "
            f"VppDatabase({str(db_path)!r}, read_only=True)"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode != 0
        assert "IOException" in proc.stderr or "lock" in proc.stderr.lower()

    # Symlink .wal and .tmp sidecar rejection
    wal_path = Path(f"{db_path}.wal")
    wal_target = tmp_path / "evil.wal"
    wal_target.write_bytes(b"wal")
    wal_path.symlink_to(wal_target)
    with pytest.raises(ValueError, match="Refusing symlink DuckDB WAL sidecar"):
        VppDatabase(db_path)
    wal_path.unlink()

    tmp_sidecar = Path(f"{db_path}.tmp")
    tmp_sidecar.symlink_to(wal_target)
    with pytest.raises(ValueError, match="Refusing symlink DuckDB temp sidecar"):
        VppDatabase(db_path)
    tmp_sidecar.unlink()

    # Corrupt stale WAL does not crash or corrupt valid DB or leaves unrecoverable state
    wal_path.write_bytes(b"corrupt stale wal bytes")
    with VppDatabase(db_path) as db:
        assert [r["run_id"] for r in list_runs(db)] == ["run-1"]

    # Directory passed as db_path is rejected cleanly
    dir_db = tmp_path / "dir.vpp.db"
    dir_db.mkdir()
    with pytest.raises(ValueError, match="Expected regular file"):
        VppDatabase(dir_db)

    # Corrupt / 0-byte DB in read_only mode raises DuckDB IOException cleanly
    empty_db = tmp_path / "empty.vpp.db"
    empty_db.write_bytes(b"")
    with pytest.raises(duckdb.IOException):
        VppDatabase(empty_db, read_only=True)

    # Tilde expansion works consistently
    monkeypatch.setenv("HOME", str(tmp_path))
    with VppDatabase("~/tilde.vpp.db") as tdb:
        ensure_run(tdb, "r-tilde")
    assert (tmp_path / "tilde.vpp.db").exists()


def test_rerun_idempotency_rollback_and_cross_scanner_dedup_multibatch(tmp_path: Path) -> None:
    db_path = tmp_path / "lifecycle.vpp.db"
    with VppDatabase(db_path) as db:
        # 1. Mid-batch failure rolls back BOTH child rows AND orphan runs row
        def _failing_gen():
            yield [_rec(title="Before crash")]
            raise RuntimeError("boom mid-ingest")

        with pytest.raises(RuntimeError, match="boom mid-ingest"):
            ingest_normalized_batches(db, "run-fail", _failing_gen())
        assert db.execute("SELECT COUNT(*) FROM runs WHERE run_id = 'run-fail'").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM findings WHERE run_id = 'run-fail'").fetchone()[0] == 0

        # 2. Cross-scanner deduplication with empty initial lists & conflicting ports/CVSS/titles
        # Lower reliability arrives FIRST with empty cwes/refs/tags/ghsa_ids;
        # higher reliability arrives SECOND on a different port with richer metadata;
        # third record from same plugin/format on another port adds a tag.
        batches = [
            [
                _rec(
                    source_format="uncredentialed-banner",
                    scanner_sig="banner:1",
                    title="Weak Banner Title",
                    cwes=[],
                    ghsa_ids=[],
                    references=[],
                    tags=[],
                    affected_port=80,
                    protocol="tcp",
                    service_name="http",
                    scanner_cvss_score=5.0,
                    detection_mode="uncredentialed_banner",
                    ingestion_confidence=0.70,
                    signal_reliability="not-a-float",  # triggers fallback cleanly
                ),
                _rec(
                    source_format="nessus-xml",
                    scanner_sig="nessus:9999",
                    title="Authoritative OpenSSL RCE",
                    cwes=["CWE-119"],
                    ghsa_ids=["GHSA-xxxx-yyyy-zzzz"],
                    references=["https://nvd.nist.gov/vuln/detail/CVE-2024-1000"],
                    tags=["openssl"],
                    affected_port=8443,
                    protocol="tcp",
                    service_name="https-alt",
                    scanner_cvss_score=9.8,
                    detection_mode="credentialed_host",
                    ingestion_confidence=0.98,
                    asset_id="   ",  # whitespace-only explicit asset_id must not stick
                ),
                _rec(
                    source_format="nessus-xml",
                    scanner_sig="nessus:9999",
                    title="Authoritative OpenSSL RCE",
                    cwes=[],
                    tags=["port-443"],
                    affected_port=443,
                    detection_mode="credentialed_host",
                    ingestion_confidence=0.95,
                ),
            ]
        ]
        stats = ingest_normalized_batches(db, "run-dedup", batches)
        assert stats["unique_findings_ingested"] == 1
        assert stats["deduplicated_findings"] == 1
        rows, total = query_findings_page(db, "run-dedup")
        assert total == 1
        r = rows[0]
        assert r["title"] == "Authoritative OpenSSL RCE"
        assert r["affected_port"] == 8443
        assert r["service_name"] == "https-alt"
        assert r["scanner_cvss_score"] == pytest.approx(9.8)
        assert r["cwes"] == ["CWE-119"]
        assert r["ghsa_ids"] == ["GHSA-xxxx-yyyy-zzzz"]
        assert r["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-1000"]
        assert set(r["tags"]) == {"openssl", "port-443"}
        assert r["asset_id"].startswith("aid_v2_")

        detail = get_finding_detail(db, "run-dedup", r["finding_id"])
        assert detail is not None
        assert len(detail["evidence"]) == 3
        assert isinstance(detail["env_tags"], dict)

        # 3. Re-running with existing --run-id via overwrite=True replaces cleanly
        ensure_run(db, "run-dedup", overwrite=True)
        ingest_normalized_batches(
            db,
            "run-dedup",
            [[_rec(title="100% cpu_usage_spike", cves=[])]],
        )
        # Parameterized search with literal % and _ wildcards must match ONLY literal % / _
        pct_rows, pct_total = query_findings_page(db, "run-dedup", search="%")
        assert pct_total == 1
        assert pct_rows[0]["title"] == "100% cpu_usage_spike"
        und_rows, und_total = query_findings_page(db, "run-dedup", search="_usage_")
        assert und_total == 1
        none_rows, none_total = query_findings_page(db, "run-dedup", search="100_cpu")
        assert none_total == 0
        assert none_rows == []

        # 4. >10,000 multi-batch deduplication across batch boundaries (12,000 rows -> 3,000 unique)
        def _multibatch_12k():
            for b in range(4):
                batch = []
                for j in range(3000):
                    asset_idx = j % 300
                    cve_idx = j // 300  # 10 CVEs per asset -> 3000 unique
                    batch.append(
                        _rec(
                            ip_address=f"10.50.{asset_idx // 250}.{asset_idx % 250 + 1}",
                            hostname=f"node-{asset_idx}.corp.local",
                            cves=[f"CVE-2025-{1000 + cve_idx}"],
                            source_format="nessus-xml" if b % 2 == 0 else "sarif-2.1.0",
                            scanner_sig=f"sig:{b}:{cve_idx}",
                            title=f"MultiBatch {cve_idx}",
                        )
                    )
                yield batch

        ensure_run(db, "run-12k", overwrite=True)
        st_12k = ingest_normalized_batches(db, "run-12k", _multibatch_12k())
        assert st_12k["raw_findings_ingested"] == 12_000
        assert st_12k["unique_findings_ingested"] == 3_000
        assert st_12k["deduplicated_findings"] == 3_000
        ev_cnt = db.execute("SELECT COUNT(*) FROM finding_evidence WHERE run_id = 'run-12k'").fetchone()[0]
        assert ev_cnt == 12_000


# ---------------------------------------------------------------------------
# 2. AssetContextMatcher: IPv6 vs IPv4 CIDRs, Globs, Case, Malformed URIs
# ---------------------------------------------------------------------------


def test_asset_context_matcher_ipv6_precedence_globs_and_malformed_uri() -> None:
    matcher = AssetContextMatcher(
        {
            "version": "v2",
            "defaults": {"criticality": "medium", "internet_facing": False},
            "rules": [
                {"id": "v6-broad", "cidrs": ["2001:db8::/32"], "criticality": "low", "internet_facing": False},
                {"id": "v6-narrow", "cidrs": ["2001:db8:abcd::/48"], "criticality": "high", "internet_facing": True},
                {"id": "v4-broad", "cidrs": ["10.0.0.0/8"], "criticality": "low"},
                {"id": "v4-narrow", "cidrs": ["10.99.0.0/16"], "criticality": "high"},
                {"id": "glob-broad", "hostnames": ["*.svc.local"], "criticality": "low"},
                {"id": "glob-spec", "hostnames": ["pay-*.svc.local"], "criticality": "critical", "internet_facing": True},
                {"id": "exact-v6", "hostnames": ["2001:0db8:abcd::1"], "criticality": "critical"},
                {"id": "alias-rule", "asset_id": "aid_v2_pay", "aliases": ["PAY-CORE.SVC.LOCAL."], "criticality": "critical"},
            ],
        }
    )

    # Alias beats exact/CIDR/glob (case-insensitive + trailing dot stripped)
    r_alias = matcher.resolve(ip="2001:db8:abcd::1", hostname="pay-core.svc.local")
    assert r_alias.matched_rule_id == "alias-rule"
    assert r_alias.match_tier == "alias"

    # Exact IPv6 beats /48 CIDR
    r_exact = matcher.resolve(ip="2001:DB8:ABCD:0000:0000:0000:0000:0001")
    assert r_exact.matched_rule_id == "exact-v6"
    assert r_exact.match_tier == "exact"

    # Longest prefix IPv6 (/48 beats /32) and IPv4 (/16 beats /8)
    assert matcher.resolve(ip="2001:db8:abcd::99").matched_rule_id == "v6-narrow"
    assert matcher.resolve(ip="2001:db8:1111::99").matched_rule_id == "v6-broad"
    assert matcher.resolve(ip="10.99.1.5").matched_rule_id == "v4-narrow"
    assert matcher.resolve(ip="10.1.1.5").matched_rule_id == "v4-broad"

    # Glob specificity (pay-*.svc.local beats *.svc.local)
    assert matcher.resolve(hostname="PAY-API.SVC.LOCAL.").matched_rule_id == "glob-spec"
    assert matcher.resolve(hostname="auth.svc.local").matched_rule_id == "glob-broad"

    # Malformed URI does not crash resolve() & whitespace-only asset_id falls back to canonical hash
    r_bad_uri = matcher.resolve(target_uri="http://[::1/bad", asset_id="   ")
    assert r_bad_uri.inventory_status == "unmatched_shadow"
    assert r_bad_uri.asset_id.startswith("aid_v2_")

    # Invalid CIDR fails closed
    with pytest.raises(ValueError, match="Invalid CIDR"):
        AssetContextMatcher({"version": "v2", "rules": [{"id": "bad", "cidrs": ["10.0.0.999/24"]}]})


# ---------------------------------------------------------------------------
# 3. DecisionsRegistry & upsert_decision: Dates, 0.0 Thresholds, Comments
# ---------------------------------------------------------------------------


def test_decisions_registry_dates_zero_thresholds_and_upsert_preservation(tmp_path: Path) -> None:
    dec_path = tmp_path / "decisions.yaml"
    dec_path.write_text(
        "# Global decisions header\n"
        "version: v2\n"
        "decisions:\n"
        "  # Preserve this entry comment\n"
        "  - id: dec-zero\n"
        "    asset_id: aid_v2_zero  # inline asset comment\n"
        "    cve_or_rule_id: CVE-2024-0001\n"
        "    status: deferred\n"
        "    rationale: Zero threshold test\n"
        "    expires_at: \"2026-11-30\"\n"
        "    assumptions:\n"
        "      in_kev: false\n"
        "      max_epss: 0.0  # strict zero\n"
        "      max_epss_percentile: 0.0\n"
        "      max_cvss: 0.0\n"
        "      internet_facing: false\n",
        encoding="utf-8",
    )

    # Update in-place preserves header, entry, and inline comments
    upsert_decision(
        dec_path,
        {
            "id": "dec-zero",
            "asset_id": "aid_v2_zero",
            "cve_or_rule_id": "CVE-2024-0001",
            "status": "deferred",
            "rationale": "Updated rationale",
            "expires_at": "2026-11-30",
            "assumptions": {
                "in_kev": False,
                "max_epss": 0.0,
                "max_epss_percentile": 0.0,
                "max_cvss": 0.0,
                "internet_facing": False,
            },
        },
    )
    yaml_text = dec_path.read_text(encoding="utf-8")
    assert "# Global decisions header" in yaml_text
    assert "# Preserve this entry comment" in yaml_text
    assert "# inline asset comment" in yaml_text
    assert "# strict zero" in yaml_text

    # Reject NaN / Inf and invalid expires_at without corrupting file
    with pytest.raises(ValueError, match="Non-finite"):
        upsert_decision(
            dec_path,
            {
                "id": "dec-nan",
                "cve_or_rule_id": "CVE-2024-0002",
                "status": "deferred",
                "rationale": "bad",
                "assumptions": {"max_epss": float("nan")},
            },
        )
    with pytest.raises(ValueError, match="expires_at"):
        upsert_decision(
            dec_path,
            {
                "id": "dec-baddate",
                "cve_or_rule_id": "CVE-2024-0003",
                "status": "deferred",
                "rationale": "bad",
                "expires_at": "not-a-date",
            },
        )

    reg = DecisionsRegistry.from_file(dec_path)
    assert len(reg.entries) == 1

    asset = {"asset_id": "aid_v2_zero", "internet_facing": False}
    # Expired-today boundary: 2026-11-30T23:59:59Z is valid; 0.0 values match max=0.0
    ev_same_day = reg.evaluate(
        asset,
        {
            "primary_cve": "CVE-2024-0001",
            "in_kev": False,
            "epss_score": 0.0,
            "epss_percentile": 0.0,
            "cvss_score": 0.0,
        },
        now_utc="2026-11-30T23:59:59z",
    )
    assert ev_same_day.status == "valid"

    # Next second (and timezone-aware offset +00:00 / -05:00) + tiny non-zero exceed 0.0
    ev_next_day = reg.evaluate(
        asset,
        {
            "primary_cve": "CVE-2024-0001",
            "in_kev": False,
            "epss_score": 0.0001,
            "epss_percentile": 0.001,
            "cvss_score": 0.1,
        },
        now_utc="2026-11-30T19:00:01-05:00",  # 2026-12-01T00:00:01Z
    )
    assert ev_next_day.status == "invalidated"
    assert set(ev_next_day.violated_predicates) == {
        "expired",
        "epss_exceeded",
        "epss_percentile_exceeded",
        "cvss_exceeded",
    }


# ---------------------------------------------------------------------------
# 4. Scoring@3.0 / cvss_utils.py: Bounds, Malformed Vectors, EPSS v5
# ---------------------------------------------------------------------------


def test_cvss_utils_and_scoring_v3_bounds_and_malformed_inputs(tmp_path: Path) -> None:
    for bad in (
        "CVSS:4.0/AV:N/AC:L",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        "AV:N/AC:L/Au:N/C:C/I:C",
        "garbage",
        None,
    ):
        assert compute_cvss_base_score(bad) is None
        assert detect_cvss_exact_version(bad) is None

    # Out-of-range, negative, NaN, and Inf CVSS scores must NOT leak as valid scores
    cvss, prov, _, _ = resolve_effective_cvss_fields(
        snap_cvss=15.0, snap_prov="NVD", scanner_cvss=7.5
    )
    assert cvss == pytest.approx(7.5)
    assert prov == "Scanner-Supplied"

    cvss_neg, prov_neg, _, _ = resolve_effective_cvss_fields(
        snap_cvss=-1.0, snap_prov="NVD", scanner_cvss=float("nan")
    )
    assert cvss_neg is None
    assert prov_neg == "Missing"

    # EPSS v5 piecewise breakpoints & clamping
    assert _epss_v5_points(0.0) == pytest.approx(0.0)
    assert _epss_v5_points(0.02) == pytest.approx(0.9)
    assert _epss_v5_points(0.04) == pytest.approx(1.8)
    assert _epss_v5_points(0.10) == pytest.approx(3.0)
    assert _epss_v5_points(0.50) == pytest.approx(4.2)
    assert _epss_v5_points(1.0) == pytest.approx(5.0)
    assert _epss_v5_points(float("nan")) == pytest.approx(0.0)
    assert _epss_v5_points(float("inf")) == pytest.approx(5.0)
    assert _epss_v5_points(-0.5) == pytest.approx(0.0)

    with VppDatabase(tmp_path / "score_bounds.vpp.db") as db:
        ensure_run(db, "r-bounds")
        ingest_normalized_batches(
            db,
            "r-bounds",
            [[_rec(cves=["CVE-2024-9001"], scanner_cvss_score=float("nan"), scanner_cvss_vector=None)]],
        )
        upsert_enrichment_snapshots(
            db,
            "r-bounds",
            [
                {
                    "cve_id": "CVE-2024-9001",
                    "cvss_score": 14.2,  # invalid out-of-range
                    "cvss_provenance": "NVD",
                    "epss_score": 1.8,  # clamped to 1.0 -> 5.0 pts
                    "epss_percentile": 0.99,
                    "in_kev": False,
                }
            ],
        )
        ctx = _make_v2_ctx(db, "r-bounds")
        res = ScoringV3Pass().run(ctx)
        sf = next(iter(res.data["scored_findings"].values()))
        assert math.isfinite(sf["raw_score"])
        assert math.isfinite(sf["operational_score"])
        assert sf["score_trace"]["cvss_provenance"] == "Missing"
        assert sf["score_trace"]["breakdown"]["epss_points"] == pytest.approx(5.0)


# ---------------------------------------------------------------------------
# 5. ACI@2.0, Triage@2.0 (BOD 26-04 + SAST P1-cap), TopN@2.0, Summary@2.0
# ---------------------------------------------------------------------------


def test_empty_run_and_bod2604_sast_cap_and_topn_p1b_ordering(tmp_path: Path) -> None:
    with VppDatabase(tmp_path / "passes.vpp.db") as db:
        # Empty-finding run executes all 4 passes cleanly
        ensure_run(db, "empty-run", profile="bod-26-04")
        ctx_empty = _make_v2_ctx(db, "empty-run", profile="bod-26-04")
        s_e = ScoringV3Pass().run(ctx_empty)
        a_e = ACIV2Pass().run(ctx_empty)
        t_e = TriageDecisionPass(profile="bod-26-04").run(ctx_empty)
        top_e = TopNV2Pass().run(ctx_empty)
        sum_e = SummaryV2Pass().run(ctx_empty)
        assert s_e.data["coverage"]["total_findings"] == 0
        assert a_e.data["metrics"]["total_findings"] == 0
        assert t_e.data["total_triaged"] == 0
        assert top_e.data["global_top_findings"] == ()
        assert sum_e.data["overview"]["total_findings"] == 0

        # BOD 26-04 SSVC boundaries & SAST P1-cap edge cases
        matcher = AssetContextMatcher(
            {
                "version": "v2",
                "rules": [
                    {"id": "ext-box", "cidrs": ["203.0.113.0/24"], "criticality": "high", "internet_facing": True},
                    {"id": "int-box", "cidrs": ["10.10.0.0/16"], "criticality": "high", "internet_facing": False},
                ],
            }
        )
        ensure_run(db, "bod-run", profile="bod-26-04")
        ingest_normalized_batches(
            db,
            "bod-run",
            [
                [
                    # 1. Exposed KEV -> P1 3-day + Forensic Triage
                    _rec(ip_address="203.0.113.5", hostname="ext-1", cves=["CVE-2024-3001"], title="Exposed KEV"),
                    # 2. Internal KEV -> P1 14-day
                    _rec(ip_address="10.10.1.5", hostname="int-1", cves=["CVE-2024-3001"], title="Internal KEV"),
                    # 3. Exposed SAST High with CWE-89 -> corroborated -> P1 (uncapped)
                    _rec(
                        ip_address="203.0.113.6",
                        hostname="ext-2",
                        cves=[],
                        cwes=["CWE-89"],
                        scanner_sig="semgrep:sql-inj",
                        title="SQL Injection",
                        severity="High",
                        detection_mode="static_sast",
                        scanner_cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    ),
                    # 4. Internal SAST with KEV CVE (active) -> uncorroborated (not internet_facing) -> SAST P1-capped to P2 60-day
                    _rec(
                        ip_address="10.10.1.6",
                        hostname="int-2",
                        cves=["CVE-2024-3001"],
                        cwes=["CWE-89"],
                        scanner_sig="semgrep:kev-sast",
                        title="Internal SAST KEV",
                        severity="Critical",
                        detection_mode="static_sast",
                    ),
                    # 5. Internal low-score remainder -> P4 Fix on Upgrade
                    _rec(
                        ip_address="10.10.1.7",
                        hostname="int-3",
                        cves=["CVE-2024-3002"],
                        title="Low Info",
                        severity="Low",
                        scanner_cvss_score=2.0,
                        scanner_cvss_vector="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                    ),
                ]
            ],
            asset_matcher=matcher,
        )
        upsert_enrichment_snapshots(
            db,
            "bod-run",
            [
                {"cve_id": "CVE-2024-3001", "cvss_score": 9.8, "epss_score": 0.85, "epss_percentile": 0.99, "in_kev": True},
                {"cve_id": "CVE-2024-3002", "cvss_score": 2.0, "epss_score": 0.001, "epss_percentile": 0.10, "in_kev": False},
            ],
        )
        ctx_bod = _make_v2_ctx(db, "bod-run", profile="bod-26-04")
        ACIV2Pass().run(ctx_bod)
        ScoringV3Pass().run(ctx_bod)
        t_bod = TriageDecisionPass(profile="bod-26-04").run(ctx_bod)
        assert t_bod.data["sast_p1_capped"] == 1

        rows, _ = query_findings_page(db, "bod-run")
        by_title = {r["title"]: r for r in rows}
        assert (by_title["Exposed KEV"]["priority_tier"], by_title["Exposed KEV"]["sla_bucket"]) == ("P1", "3-day + Forensic Triage")
        assert (by_title["Internal KEV"]["priority_tier"], by_title["Internal KEV"]["sla_bucket"]) == ("P1", "14-day")
        assert by_title["SQL Injection"]["priority_tier"] == "P1"
        assert (by_title["Internal SAST KEV"]["priority_tier"], by_title["Internal SAST KEV"]["sla_bucket"]) == ("P2", "60-day")
        assert (by_title["Low Info"]["priority_tier"], by_title["Low Info"]["sla_bucket"]) == ("P4", "Fix on Upgrade")

        # TopN@2.0 ranks P1B between P1 and P2 (never behind P4)
        ensure_run(db, "p1b-run")
        ingest_normalized_batches(
            db,
            "p1b-run",
            [
                [
                    _rec(ip_address="10.1.0.1", cves=["CVE-2024-4001"], title="Tier P2"),
                    _rec(ip_address="10.1.0.2", cves=["CVE-2024-4002"], title="Tier P1B"),
                    _rec(ip_address="10.1.0.3", cves=["CVE-2024-4003"], title="Tier P4"),
                ]
            ],
        )
        p_rows, _ = query_findings_page(db, "p1b-run")
        p_map = {r["title"]: r for r in p_rows}
        upsert_scores(
            db,
            "p1b-run",
            [
                {"finding_id": p_map["Tier P2"]["finding_id"], "asset_id": p_map["Tier P2"]["asset_id"], "raw_risk_score": 8.0, "operational_score": 7.0, "risk_band": "High"},
                {"finding_id": p_map["Tier P1B"]["finding_id"], "asset_id": p_map["Tier P1B"]["asset_id"], "raw_risk_score": 9.0, "operational_score": 8.0, "risk_band": "High"},
                {"finding_id": p_map["Tier P4"]["finding_id"], "asset_id": p_map["Tier P4"]["asset_id"], "raw_risk_score": 3.0, "operational_score": 2.0, "risk_band": "Low"},
            ],
        )
        upsert_triage_decisions(
            db,
            "p1b-run",
            [
                {"finding_id": p_map["Tier P2"]["finding_id"], "asset_id": p_map["Tier P2"]["asset_id"], "priority_tier": "P2", "sla_bucket": "60-day", "decision_status": "active"},
                {"finding_id": p_map["Tier P1B"]["finding_id"], "asset_id": p_map["Tier P1B"]["asset_id"], "priority_tier": "P1B", "sla_bucket": "14-day", "decision_status": "active"},
                {"finding_id": p_map["Tier P4"]["finding_id"], "asset_id": p_map["Tier P4"]["asset_id"], "priority_tier": "P4", "sla_bucket": "Fix on Upgrade", "decision_status": "active"},
            ],
        )
        top_p1b = TopNV2Pass(k=10).run(_make_v2_ctx(db, "p1b-run"))
        ordered_fids = [item["finding_id"] for item in top_p1b.data["global_top_findings"]]
        assert ordered_fids == [
            p_map["Tier P1B"]["finding_id"],
            p_map["Tier P2"]["finding_id"],
            p_map["Tier P4"]["finding_id"],
        ]


# ---------------------------------------------------------------------------
# 6. DiffEngine: Re-enrich Repeated, Same-Run, Single-Run, Deleted Baseline
# ---------------------------------------------------------------------------


def test_diff_engine_lifecycle_re_enrich_deleted_baseline_and_stale_assumptions(tmp_path: Path) -> None:
    with VppDatabase(tmp_path / "diff_life.vpp.db") as db:
        # Single-run DB behavior
        ensure_run(db, "run-1", created_at_utc="2026-01-01T00:00:00Z", profile="bod-26-04")
        ingest_normalized_batches(
            db,
            "run-1",
            [
                [
                    _rec(ip_address="10.0.0.5", hostname="db-1", cves=["CVE-2024-5001"], title="Deferred Vuln"),
                    _rec(ip_address="10.0.0.6", hostname="app-2", cves=["CVE-2024-5002"], title="Baseline Drift Vuln", scanner_cvss_score=2.5),
                ]
            ],
        )
        upsert_enrichment_snapshots(
            db,
            "run-1",
            [
                {"cve_id": "CVE-2024-5001", "cvss_score": 5.0, "epss_score": 0.01, "epss_percentile": 0.30, "in_kev": False},
                {"cve_id": "CVE-2024-5002", "cvss_score": 2.5, "epss_score": 0.005, "epss_percentile": 0.10, "in_kev": False},
            ],
        )
        reg_v1 = DecisionsRegistry(
            [
                {
                    "id": "dec-5001",
                    "cve_or_rule_id": "CVE-2024-5001",
                    "status": "deferred",
                    "rationale": "Not in KEV and EPSS=0",
                    "expires_at": "2026-06-01",
                    "assumptions": {"in_kev": False, "max_epss": 0.0},
                }
            ]
        )
        ctx1 = _make_v2_ctx(db, "run-1", profile="bod-26-04", decisions_registry=reg_v1)
        ACIV2Pass().run(ctx1)
        ScoringV3Pass().run(ctx1)
        TriageDecisionPass(profile="bod-26-04", decisions_registry=reg_v1, now_utc="2026-02-01").run(ctx1)

        with pytest.raises(ValueError, match="At least 2 runs"):
            resolve_run_ids(db)
        assert resolve_re_enrich_run_ids(db) == ("run-1", "run-1")

        # Baseline == target diff produces zero deltas
        same_rep = DiffEngine(db, now_utc="2026-02-01").compare("run-1", "run-1", persist=True)
        assert same_rep.summary.newly_introduced_all == 0
        assert same_rep.summary.verified_remediated == 0
        assert same_rep.summary.threat_intel_escalated == 0
        # Wait: dec-5001 has max_epss=0.0 while run-1 has epss=0.01 -> invalidated!
        assert same_rep.summary.invalidated_assumptions == 1

        # Repeated --re-enrich clones cleanly multiple times
        b1, t1 = resolve_re_enrich_run_ids(db)
        re1 = clone_run_for_re_enrichment(db, t1, "run-1__re_enriched_1", baseline_run_id=b1)
        upsert_enrichment_snapshots(
            db,
            re1,
            [
                {"cve_id": "CVE-2024-5001", "cvss_score": 5.0, "epss_score": 0.02, "epss_percentile": 0.50, "in_kev": True},
                {"cve_id": "CVE-2024-5002", "cvss_score": 9.8, "epss_score": 0.85, "epss_percentile": 0.99, "in_kev": True},
            ],
        )
        ctx_re1 = _make_v2_ctx(db, re1, profile="bod-26-04", decisions_registry=reg_v1)
        ACIV2Pass().run(ctx_re1)
        ScoringV3Pass().run(ctx_re1)
        TriageDecisionPass(profile="bod-26-04", decisions_registry=reg_v1, now_utc="2026-07-01").run(ctx_re1)

        b2, t2 = resolve_re_enrich_run_ids(db)
        assert (b2, t2) == ("run-1", "run-1__re_enriched_1")
        re2 = clone_run_for_re_enrichment(db, t2, "run-1__re_enriched_2", baseline_run_id=b2)
        upsert_enrichment_snapshots(
            db,
            re2,
            [
                {"cve_id": "CVE-2024-5001", "cvss_score": 5.0, "epss_score": 0.02, "epss_percentile": 0.50, "in_kev": True},
                {"cve_id": "CVE-2024-5002", "cvss_score": 9.8, "epss_score": 0.85, "epss_percentile": 0.99, "in_kev": True},
            ],
        )
        ctx_re2 = _make_v2_ctx(db, re2, profile="bod-26-04", decisions_registry=reg_v1)
        ACIV2Pass().run(ctx_re2)
        ScoringV3Pass().run(ctx_re2)
        TriageDecisionPass(profile="bod-26-04", decisions_registry=reg_v1, now_utc="2026-07-01").run(ctx_re2)

        rep = DiffEngine(db, decisions_registry=reg_v1, now_utc="2026-07-01").compare(
            "run-1", re2, persist=True
        )
        assert rep.summary.invalidated_assumptions == 2
        assert evaluate_fail_gate(rep, "stale-assumption") == 2
        assert evaluate_fail_gate(rep, "p1") == 2

        # Corrupt stored expires_at in triage_decisions fails CLOSED (never silently valid)
        db.execute(
            """
            UPDATE triage_decisions
            SET decision_status = 'deferred_valid',
                assumed_state_json = '{"expires_at": "corrupt-date"}'
            WHERE run_id = ? AND finding_id = (
                SELECT finding_id FROM findings WHERE run_id = ? AND primary_cve = 'CVE-2024-5001'
            )
            """,
            [re2, re2],
        )
        rep_corrupt = DiffEngine(db, now_utc="2026-02-01").compare("run-1", re2)
        assert any(
            "expired" in item.violated_predicates for item in rep_corrupt.invalidated_assumptions
        )

        # Deleted baseline run handled cleanly
        delete_run(db, "run-1")
        with pytest.raises(ValueError, match="does not exist"):
            resolve_run_ids(db, base_run_id="run-1", target_run_id=re2)
        # Omitting base_run_id falls back from missing baseline_run_id to surviving earlier run re1
        assert resolve_run_ids(db, target_run_id=re2) == (re1, re2)


# ---------------------------------------------------------------------------
# 7. Webhook SSRF Guardrails (config_validator.py)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "blocked_url",
    [
        "https://100.64.0.1/hook",
        "https://198.18.0.1/hook",
        "https://[::ffff:100.64.0.1]/hook",
        "https://[64:ff9b::1]/hook",
        "https://:@evil.com/hook",
        "https://user@evil.com/hook",
    ],
)
def test_webhook_ssrf_blocks_cgnat_reserved_and_empty_userinfo(
    blocked_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VP_WEBHOOK_ALLOW_PRIVATE", raising=False)
    with pytest.raises(ValueError):
        validate_webhook_https_url(blocked_url)


def test_webhook_ssrf_allows_public_https_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VP_WEBHOOK_ALLOW_PRIVATE", raising=False)
    assert validate_webhook_https_url("https://8.8.8.8/hook") == "https://8.8.8.8/hook"
