# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Phase 1.4 adversarial gate tests for v2.1.2 engine, enrichment, parser, storage & reporting fixes.

Covers findings F-013..F-021, F-023, F-024, and F-031 multi-tier repository contract.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace as dc_replace
from datetime import datetime, timedelta, timezone
import gzip
import json
import math
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import (
    Asset,
    AssetObservation,
    FeedCachePolicy,
    FeedSpec,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
)
from vulnparse_pin.core.classes.scoring_pol import ScoringPolicyV1
from vulnparse_pin.core.passes.Scoring.scoringPass import (
    ScoringPass,
    ScoringV3Pass,
    _safe_float as scoring_safe_float,
    _score_components_from_policy,
    _score_signal_components_from_policy_values,
)
from vulnparse_pin.core.passes.TopN.TN_triage_semantics import (
    ParsedPredicate,
    validate_and_normalize_semantics,
)
from vulnparse_pin.core.passes.TopN.topn_pass import TopNPass
from vulnparse_pin.core.passes.TopN.workers import (
    _infer_exposure_worker,
    _predicate_matches_worker,
)
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.ml.calibration import (
    compute_brier_score,
    compute_ece,
    compute_pr_auc,
    compute_roc_auc,
    evaluate_calibration,
    fit_platt_scaler,
    logit,
    sigmoid,
)
from vulnparse_pin.ml.pre_kev import _clamp_prob
from vulnparse_pin.parsers.base_parser import BaseParser
from vulnparse_pin.utils.feed_cache import FeedCacheManager, _open_https_stream
from vulnparse_pin.utils.ghsa_enrichment import (
    GHSAEnrichmentSource,
    _MAX_GHSA_RESPONSE_BYTES,
)
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache


def _make_ctx(tmp_path: Path, *, config: Dict[str, Any] | None = None) -> RunContext:
    logger = LoggerWrapper(log_file=str(tmp_path / "phase1_gates.log"))
    cache_dir = tmp_path / "cache"
    nvd_dir = cache_dir / "nvd"
    cache_dir.mkdir(parents=True, exist_ok=True)
    nvd_dir.mkdir(parents=True, exist_ok=True)
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
    )
    paths = dc_replace(
        AppPaths.resolve(portable=True),
        cache_dir=cache_dir,
        nvd_feeds_dir=nvd_dir,
        log_dir=tmp_path,
        output_dir=tmp_path,
    )
    specs = {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
    }
    policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 6, "kev": 24})
    fc = FeedCacheManager(
        cache_dir=cache_dir,
        pfh=pfh,
        logger=logger,
        specs=specs,
        policy=policy,
        nvd_feeds_dir=nvd_dir,
    )
    svc = Services(
        feed_cache=fc,
        global_config=config or {"feed_cache": {"feeds": {"nvd": {"enabled": True}}}},
    )
    return RunContext(paths=paths, pfh=pfh, logger=logger, services=svc)


def _valid_triage_raw_config() -> Dict[str, Any]:
    return {
        "topn": {
            "rank_basis": "raw",
            "decay": [1.0, 0.5, 0.25],
            "max_assets": 25,
            "max_findings_per_asset": 10,
            "include_global_top_findings": True,
            "global_top_findings_max": 50,
        },
        "inference": {
            "confidence_thresholds": {"low": 0, "medium": 2, "high": 4},
            "public_service_ports": [80, 443],
            "allow_predicates": [
                "ip_is_public",
                "ip_is_private",
                "ip_is_private_no_public_ports",
                "any_port_in_public_list",
                "port_in",
                "hostname_contains_any",
                "finding_text_contains_any",
                "criticality_is",
            ],
            "finding_text_min_token_matches": 2,
            "finding_text_title_weight": 3,
            "finding_text_description_weight": 2,
            "finding_text_plugin_output_weight": 1,
            "finding_text_max_weighted_hits": 4,
            "finding_text_conflict_tokens": ["internal"],
            "finding_text_conflict_penalty": 2,
            "finding_text_diminishing_factors": [1.0, 0.6, 0.4],
            "rules": [
                {
                    "id": "r_pub_ip",
                    "enabled": True,
                    "tag": "externally_facing",
                    "weight": 4,
                    "when": "ip_is_public",
                    "evidence": "Public IP address",
                },
                {
                    "id": "r_priv_no_pub",
                    "enabled": True,
                    "tag": "externally_facing",
                    "weight": -3,
                    "when": "ip_is_private_no_public_ports",
                    "evidence": "Private IP with no public ports",
                },
            ],
        },
        "aci": {
            "enabled": True,
            "min_confidence": 0.6,
            "max_uplift": 2.0,
            "asset_uplift_weight": 0.5,
            "exploit_boost": {"enabled": True, "weight": 0.25, "max_bonus": 0.2},
            "capability_rules": [
                {
                    "id": "cap_rce",
                    "enabled": True,
                    "capability": "rce",
                    "signals": ["remote code execution"],
                    "weight": 0.8,
                }
            ],
            "chain_rules": [
                {
                    "id": "chain_rce",
                    "enabled": True,
                    "requires_all": ["rce"],
                    "label": "Direct RCE",
                }
            ],
        },
        "triage_policy": {
            "enabled": True,
            "oal1_risk_bands": ["critical", "high"],
            "oal2_risk_bands": ["critical", "high", "medium"],
            "oal2_min_aci_confidence": 0.8,
        },
    }


# ---------------------------------------------------------------------------
# F-013: GHSA traversal, redirect/size bounds, and cross-origin auth stripping
# ---------------------------------------------------------------------------

def test_ghsa_and_feed_cache_block_traversal_redirects_and_auth_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx = _make_ctx(tmp_path)
    source = GHSAEnrichmentSource(ctx)

    called_urls: List[str] = []

    def _forbidden_get(url: str, **_kwargs: Any) -> Any:
        called_urls.append(url)
        raise AssertionError(f"HTTP request must not be sent for invalid ID: {url}")

    monkeypatch.setattr("vulnparse_pin.utils.ghsa_enrichment.requests.get", _forbidden_get)

    malicious_ids = [
        "../users/admin",
        "GHSA-2345-cfgh-jmpq/../other",
        "GHSA-2345-cfgh-jmpq%2f..",
        "GHSA-2345-cfgh-jmpq?per_page=100",
        "GHSA-2345-cfgh-jmpq#fragment",
        " GHSA-2345-cfgh-jmpq",
        "GHSA-2345-cfgh-jmpq ",
        "GHSA-2345-cfgh-jmpq\n",
        "GHSA-1111-aaaa-bbbb",  # invalid GHSA alphabet characters
        "",
    ]
    for bad_id in malicious_ids:
        assert source._fetch_advisory(bad_id) is None
    assert called_urls == []

    # Valid normalized GHSA ID enforces allow_redirects=False and bounded body
    seen_calls: List[Dict[str, Any]] = []

    class _StreamResp:
        def __init__(
            self,
            *,
            status_code: int = 200,
            headers: Dict[str, str] | None = None,
            chunks: List[bytes] | None = None,
        ) -> None:
            self.status_code = status_code
            self.headers = headers or {}
            self._chunks = chunks or [b"{}"]
            self.closed = False

        def raise_for_status(self) -> None:
            if self.status_code >= 400:
                raise RuntimeError(f"HTTP {self.status_code}")

        def iter_content(self, chunk_size: int = 65536):
            _ = chunk_size
            yield from self._chunks

        def close(self) -> None:
            self.closed = True

    def _ok_get(url: str, **kwargs: Any) -> _StreamResp:
        seen_calls.append({"url": url, "kwargs": kwargs})
        body = json.dumps({"ghsa_id": "GHSA-2345-cfgh-jmpq", "severity": "HIGH"}).encode("utf-8")
        return _StreamResp(status_code=200, chunks=[body])

    monkeypatch.setattr("vulnparse_pin.utils.ghsa_enrichment.requests.get", _ok_get)
    adv = source._fetch_advisory("ghsa-2345-CFGH-jmpq")
    assert adv is not None
    assert adv["ghsa_id"] == "GHSA-2345-cfgh-jmpq"
    assert seen_calls[0]["url"].endswith("/GHSA-2345-cfgh-jmpq")
    assert seen_calls[0]["kwargs"].get("allow_redirects") is False
    assert seen_calls[0]["kwargs"].get("stream") is True

    # Reject 3xx redirects in BOTH _fetch_advisory and _fetch_advisories_by_cve
    def _redirect_get(url: str, **kwargs: Any) -> _StreamResp:
        assert kwargs.get("allow_redirects") is False
        return _StreamResp(status_code=302, headers={"Location": "https://evil.example.test/steal"})

    monkeypatch.setattr("vulnparse_pin.utils.ghsa_enrichment.requests.get", _redirect_get)
    assert source._fetch_advisory("GHSA-3456-cfgh-jmpq") is None
    assert source._fetch_advisories_by_cve("CVE-2026-12001") == []

    # Reject oversized Content-Length and oversized streamed body in BOTH fetchers
    def _oversize_cl_get(url: str, **kwargs: Any) -> _StreamResp:
        assert kwargs.get("allow_redirects") is False
        return _StreamResp(
            status_code=200,
            headers={"Content-Length": str(_MAX_GHSA_RESPONSE_BYTES + 1)},
            chunks=[b"{}"],
        )

    monkeypatch.setattr("vulnparse_pin.utils.ghsa_enrichment.requests.get", _oversize_cl_get)
    assert source._fetch_advisory("GHSA-4567-cfgh-jmpq") is None
    assert source._fetch_advisories_by_cve("CVE-2026-12002") == []

    def _oversize_stream_get(url: str, **kwargs: Any) -> _StreamResp:
        assert kwargs.get("allow_redirects") is False
        big_chunk = b"x" * ((_MAX_GHSA_RESPONSE_BYTES // 2) + 64)
        return _StreamResp(status_code=200, chunks=[big_chunk, big_chunk])

    monkeypatch.setattr("vulnparse_pin.utils.ghsa_enrichment.requests.get", _oversize_stream_get)
    assert source._fetch_advisory("GHSA-5678-cfgh-jmpq") is None
    assert source._fetch_advisories_by_cve("CVE-2026-12003") == []

    # feed_cache._open_https_stream: strip Authorization / Cookie / Proxy-Authorization on cross-origin redirect
    hop_headers: List[Dict[str, str]] = []
    hop_urls: List[str] = []

    class _HopResp:
        def __init__(self, status_code: int, url: str, headers: Dict[str, str] | None = None) -> None:
            self.status_code = status_code
            self.url = url
            self.headers = headers or {}

        def raise_for_status(self) -> None:
            return None

        def close(self) -> None:
            return None

    def _redirect_chain(url: str, **kwargs: Any) -> _HopResp:
        assert kwargs.get("allow_redirects") is False
        hop_urls.append(url)
        hop_headers.append(dict(kwargs.get("headers") or {}))
        if url == "https://feeds.example.test/start":
            # Same origin (explicit :443 matches default HTTPS port) -> keep auth headers
            return _HopResp(302, url, {"Location": "https://feeds.example.test:443/same-origin"})
        if url == "https://feeds.example.test:443/same-origin":
            # Cross-origin host redirect -> MUST strip auth/cookie/proxy-auth case-insensitively
            return _HopResp(302, url, {"Location": "https://cdn.other.test/payload"})
        if url == "https://cdn.other.test/payload":
            # Redirecting back to original origin MUST keep sensitive headers stripped
            return _HopResp(302, url, {"Location": "https://feeds.example.test/final"})
        return _HopResp(200, url)

    orig_headers = {
        "Authorization": "Bearer secret-token",
        "cookie": "session=abc123",
        "Proxy-Authorization": "Basic dXNlcjpwYXNz",
        "User-Agent": "VulnParse-Pin-Test",
    }
    with _open_https_stream(
        "https://feeds.example.test/start",
        timeout=5,
        headers=orig_headers,
        label="RedirectAuthTest",
        requests_get=_redirect_chain,
    ) as resp:
        assert resp.status_code == 200

    assert len(hop_headers) == 4
    # Caller's dict must not be mutated
    assert "Authorization" in orig_headers
    assert "cookie" in orig_headers
    # Hop 0 (initial) & Hop 1 (same origin :443) retain headers
    for idx in (0, 1):
        assert hop_headers[idx].get("Authorization") == "Bearer secret-token"
        assert hop_headers[idx].get("cookie") == "session=abc123"
        assert hop_headers[idx].get("Proxy-Authorization") == "Basic dXNlcjpwYXNz"
        assert hop_headers[idx].get("User-Agent") == "VulnParse-Pin-Test"
    # Hop 2 (cross-origin host) & Hop 3 (redirect back) strip all sensitive headers
    for idx in (2, 3):
        lower_keys = {k.lower() for k in hop_headers[idx]}
        assert "authorization" not in lower_keys
        assert "cookie" not in lower_keys
        assert "proxy-authorization" not in lower_keys
        assert hop_headers[idx].get("User-Agent") == "VulnParse-Pin-Test"

    # Cross-port redirect on same host is also cross-origin
    port_headers: List[Dict[str, str]] = []

    def _port_redirect(url: str, **kwargs: Any) -> _HopResp:
        port_headers.append(dict(kwargs.get("headers") or {}))
        if url == "https://feeds.example.test/start":
            return _HopResp(302, url, {"Location": "https://feeds.example.test:8443/other-port"})
        return _HopResp(200, url)

    with _open_https_stream(
        "https://feeds.example.test/start",
        timeout=5,
        headers={"authorization": "Bearer port-secret", "User-Agent": "VPP"},
        label="PortOriginTest",
        requests_get=_port_redirect,
    ):
        pass

    assert "authorization" in {k.lower() for k in port_headers[0]}
    assert "authorization" not in {k.lower() for k in port_headers[1]}


def test_ghsa_offline_directory_loads_flat_snapshot_and_rejects_non_advisory_json(
    tmp_path: Path,
) -> None:
    """Flat lowercase GHSA snapshot directories (e.g. ghsa_demo.json) load while non-advisory JSON fails closed."""
    from vulnparse_pin.utils.ghsa_enrichment import GHSAEnrichmentSource

    flat_dir = tmp_path / "flat_ghsa"
    flat_dir.mkdir()
    (flat_dir / "ghsa_demo.json").write_text(
        json.dumps(
            {
                "id": "GHSA-jchw-253m-c5p7",
                "aliases": ["CVE-2023-26136"],
                "summary": "tough-cookie Prototype Pollution vulnerability",
                "affected": [{"package": {"ecosystem": "npm", "name": "tough-cookie"}}],
            }
        ),
        encoding="utf-8",
    )
    run_ok_dir = tmp_path / "run_ok"
    run_ok_dir.mkdir()
    ctx_ok = _make_ctx(run_ok_dir)
    ctx_ok.pfh.allowed_roots.append(flat_dir.resolve())
    src_ok = GHSAEnrichmentSource(ctx_ok)
    assert src_ok.load_offline(db_path=str(flat_dir), force_reindex=True) is True
    assert "CVE-2023-26136" in src_ok.ghsa_by_cve

    junk_dir = tmp_path / "junk_ghsa"
    junk_dir.mkdir()
    (junk_dir / "unrelated.json").write_text(json.dumps({"unrelated": 1}), encoding="utf-8")
    run_bad_dir = tmp_path / "run_bad"
    run_bad_dir.mkdir()
    ctx_bad = _make_ctx(run_bad_dir)
    ctx_bad.pfh.allowed_roots.append(junk_dir.resolve())
    src_bad = GHSAEnrichmentSource(ctx_bad)
    assert src_bad.load_offline(db_path=str(junk_dir), force_reindex=True) is False


# ---------------------------------------------------------------------------
# F-014: FeedSpec.ttl_hours no infinite recursion & finite guard
# ---------------------------------------------------------------------------

def test_feed_spec_ttl_hours_no_recursion_and_finite() -> None:
    default_spec = FeedSpec(key="epss", filename="epss.csv", label="EPSS")
    assert default_spec.ttl_hours == 24.0

    sec_spec = FeedSpec(key="epss", filename="epss.csv", label="EPSS", ttl_seconds=7200)
    assert sec_spec.ttl_hours == pytest.approx(2.0)

    hr_spec = FeedSpec(key="epss", filename="epss.csv", label="EPSS", ttl_hours_value=6.5)
    assert hr_spec.ttl_hours == pytest.approx(6.5)

    offline_spec = FeedSpec(key="epss", filename="epss.csv", label="EPSS", ttl_hours_value=-1.0)
    assert offline_spec.ttl_hours == pytest.approx(-1.0)

    for bad in (float("nan"), float("inf"), float("-inf"), True, False):
        with pytest.raises(ValueError):
            _ = FeedSpec(key="k", filename="f", label="l", ttl_hours_value=bad).ttl_hours  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            _ = FeedSpec(key="k", filename="f", label="l", ttl_seconds=bad).ttl_hours  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# F-015 & F-031: 0-finding asset/alias re-ingest, dedup staging upserts, multi-tier filter
# ---------------------------------------------------------------------------

def test_repositories_zero_finding_reingest_and_deduplicated_staging_upserts(tmp_path: Path) -> None:
    from vulnparse_pin.storage.db import VppDatabase
    from vulnparse_pin.storage.repositories import (
        ensure_run,
        ingest_normalized_batches,
        query_findings_page,
        upsert_aci_signals,
        upsert_enrichment_snapshots,
        upsert_scores,
        upsert_triage_decisions,
    )

    with VppDatabase(tmp_path / "repo_gates.vpp.db") as db:
        run_id = "run-zero-reingest"
        ensure_run(db, run_id, vpp_version="2.1.1", profile="bod-26-04")

        # Pre-seed an existing asset & alias with 0 findings in this run
        db.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
                image_or_repo, os, declared_criticality, derived_criticality,
                internet_facing, owner, env_tags_json, inventory_status,
                matched_rule_id, open_ports_json
            ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            [
                run_id,
                "aid_preseeded_01",
                "ip:10.0.1.50",
                "db-01.internal",
                "10.0.1.50",
                "Linux",
                "high",
                "high",
                False,
                "platform",
                "[]",
                "matched",
                "[22]",
            ],
        )
        db.execute(
            "INSERT INTO asset_aliases (run_id, asset_id, alias_type, alias_value) VALUES (?, ?, ?, ?)",
            [run_id, "aid_preseeded_01", "ip", "10.0.1.50"],
        )
        db.execute(
            "INSERT INTO asset_aliases (run_id, asset_id, alias_type, alias_value) VALUES (?, ?, ?, ?)",
            [run_id, "aid_preseeded_01", "hostname", "db-01.internal"],
        )

        # Ingest findings targeting the exact same pre-existing asset_id & aliases (0 findings prior!)
        stats = ingest_normalized_batches(
            db,
            run_id,
            [
                [
                    {
                        "asset_id": "aid_preseeded_01",
                        "ip_address": "10.0.1.50",
                        "hostname": "db-01.internal",
                        "asset_metadata": {"open_ports": [443]},
                        "source_format": "nessus-xml",
                        "scanner_sig": "nessus:90001",
                        "title": "Finding One P1",
                        "description": "Desc 1",
                        "severity": "Critical",
                        "cves": ["CVE-2026-10001"],
                        "affected_port": 443,
                        "protocol": "tcp",
                    },
                    {
                        "asset_id": "aid_preseeded_01",
                        "ip_address": "10.0.1.50",
                        "hostname": "db-01.internal",
                        "asset_metadata": {"open_ports": [8443]},
                        "source_format": "nessus-xml",
                        "scanner_sig": "nessus:90002",
                        "title": "Finding Two P1B",
                        "description": "Desc 2",
                        "severity": "High",
                        "cves": ["CVE-2026-10002"],
                        "affected_port": 8443,
                        "protocol": "tcp",
                    },
                    {
                        "asset_id": "aid_preseeded_01",
                        "ip_address": "10.0.1.50",
                        "hostname": "db-01.internal",
                        "source_format": "nessus-xml",
                        "scanner_sig": "nessus:90003",
                        "title": "Finding Three P2",
                        "description": "Desc 3",
                        "severity": "Medium",
                        "cves": ["CVE-2026-10003"],
                        "affected_port": 8080,
                        "protocol": "tcp",
                    },
                ]
            ],
        )
        assert stats["unique_findings_ingested"] == 3
        ports_raw = db.execute(
            "SELECT open_ports_json FROM assets WHERE run_id = ? AND asset_id = ?",
            [run_id, "aid_preseeded_01"],
        ).fetchone()[0]
        assert set(json.loads(ports_raw)) == {22, 443, 8080, 8443}
        ip_alias_cnt = db.execute(
            "SELECT COUNT(*) FROM asset_aliases WHERE run_id = ? AND asset_id = ? AND alias_type = 'ip' AND alias_value = '10.0.1.50'",
            [run_id, "aid_preseeded_01"],
        ).fetchone()[0]
        assert ip_alias_cnt == 1

        fids = [
            row[0]
            for row in db.execute(
                "SELECT finding_id FROM findings WHERE run_id = ? ORDER BY primary_cve ASC",
                [run_id],
            ).fetchall()
        ]
        assert len(fids) == 3
        fid1, fid2, fid3 = fids

        # Duplicate conflict keys in single staging batch across all 4 upserts (last row must win)
        n_enr = upsert_enrichment_snapshots(
            db,
            run_id,
            [
                {"cve_id": "cve-2026-10001", "cvss_score": 5.0, "in_kev": False},
                {"cve_id": "CVE-2026-10001", "cvss_score": 9.8, "in_kev": True},
            ],
        )
        assert n_enr == 1
        enr_row = db.execute(
            "SELECT cvss_score, in_kev FROM enrichment_snapshots WHERE run_id = ? AND cve_id = ?",
            [run_id, "CVE-2026-10001"],
        ).fetchone()
        assert enr_row[0] == pytest.approx(9.8)
        assert enr_row[1] is True

        n_aci = upsert_aci_signals(
            db,
            run_id,
            [
                {"finding_id": fid1, "asset_id": "aid_preseeded_01", "confidence": 0.2, "uplift_score": 0.1},
                {"finding_id": fid1, "asset_id": "aid_preseeded_01", "confidence": 0.91, "uplift_score": 1.5},
            ],
        )
        assert n_aci == 1
        aci_row = db.execute(
            "SELECT confidence, uplift_score FROM aci_signals WHERE run_id = ? AND finding_id = ?",
            [run_id, fid1],
        ).fetchone()
        assert aci_row[0] == pytest.approx(0.91)
        assert aci_row[1] == pytest.approx(1.5)

        n_scores = upsert_scores(
            db,
            run_id,
            [
                {"finding_id": fid1, "asset_id": "aid_preseeded_01", "raw_risk_score": 4.0, "operational_score": 4.0, "risk_band": "Medium"},
                {"finding_id": fid1, "asset_id": "aid_preseeded_01", "raw_risk_score": 9.9, "operational_score": 9.7, "risk_band": "Critical"},
                {"finding_id": fid2, "asset_id": "aid_preseeded_01", "raw_risk_score": 8.0, "operational_score": 8.0, "risk_band": "High"},
                {"finding_id": fid3, "asset_id": "aid_preseeded_01", "raw_risk_score": 5.5, "operational_score": 5.5, "risk_band": "Medium"},
            ],
        )
        assert n_scores == 3
        sc_row = db.execute(
            "SELECT raw_risk_score, risk_band FROM scores WHERE run_id = ? AND finding_id = ?",
            [run_id, fid1],
        ).fetchone()
        assert sc_row[0] == pytest.approx(9.9)
        assert sc_row[1] == "Critical"

        n_td = upsert_triage_decisions(
            db,
            run_id,
            [
                {"finding_id": fid1, "asset_id": "aid_preseeded_01", "priority_tier": "P3", "sla_bucket": "60-day", "decision_status": "active"},
                {"finding_id": fid1, "asset_id": "aid_preseeded_01", "priority_tier": "P1", "sla_bucket": "3-day + Forensic Triage", "decision_status": "active"},
                {"finding_id": fid2, "asset_id": "aid_preseeded_01", "priority_tier": "P1B", "sla_bucket": "14-day", "decision_status": "active"},
                {"finding_id": fid3, "asset_id": "aid_preseeded_01", "priority_tier": "P2", "sla_bucket": "14-day", "decision_status": "active"},
            ],
        )
        assert n_td == 3
        td_row = db.execute(
            "SELECT priority_tier FROM triage_decisions WHERE run_id = ? AND finding_id = ?",
            [run_id, fid1],
        ).fetchone()
        assert td_row[0] == "P1"

        # F-031 multi-tier comma filter vs single-tier exact filter
        p1_only, p1_total = query_findings_page(db, run_id, priority_tier="P1")
        assert p1_total == 1
        assert [r["finding_id"] for r in p1_only] == [fid1]

        p1_and_p1b, multi_total = query_findings_page(db, run_id, priority_tier=" p1 , P1B , ")
        assert multi_total == 2
        assert {r["finding_id"] for r in p1_and_p1b} == {fid1, fid2}

        empty_rows, empty_total = query_findings_page(db, run_id, priority_tier=" , , ")
        assert empty_total == 0
        assert empty_rows == []


# ---------------------------------------------------------------------------
# F-016: Concurrent NVDFeedCache SQLite upserts/lookups preserve signature
# ---------------------------------------------------------------------------

def test_nvdcacher_concurrent_threads_preserve_sqlite_signature(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "phase1-concurrent-secret")
    ctx = _make_ctx(tmp_path)
    cache = NVDFeedCache(ctx)
    assert cache._sqlite_enabled is True
    assert cache._sqlite_path is not None

    # Create 4 gzipped NVD year feeds and parse them concurrently via refresh()
    feed_paths: Dict[int, Path] = {}
    for year in (2022, 2023, 2024, 2025):
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": f"CVE-{year}-{1000 + idx:04d}",
                        "descriptions": [{"lang": "en", "value": f"Desc {year}-{idx}"}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "type": "Primary",
                                    "source": "nvd@nist.gov",
                                    "cvssData": {
                                        "baseScore": 7.5,
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    },
                                }
                            ]
                        },
                    }
                }
                for idx in range(25)
            ]
        }
        p = ctx.paths.nvd_feeds_dir / f"{year}.json.gz"
        with gzip.open(p, "wb") as gz:
            gz.write(json.dumps(payload).encode("utf-8"))
        feed_paths[year] = p

    class _StubFeedCache:
        def resolve_nvd_feed(self, *, key: str, **_kwargs: Any) -> str:
            if key.startswith("nvd.year."):
                yr = int(key.split(".")[-1])
                if yr in feed_paths:
                    return str(feed_paths[yr])
            raise FileNotFoundError(key)

    cache.refresh(
        config={"feed_cache": {"feeds": {"nvd": {"enabled": True, "start_year": 2022, "end_year": 2025}}}},
        feed_cache=_StubFeedCache(),
        refresh_cache=False,
        offline=True,
        years={2022, 2023, 2024, 2025},
        include_modified=False,
    )

    # Stress concurrent _sqlite_upsert + _sqlite_get_one across threads
    def _worker(tid: int) -> None:
        batch = [
            {
                "id": f"CVE-2026-{tid:02d}{idx:02d}",
                "description": f"Concurrent {tid}-{idx}",
                "cvss_score": 8.1,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "cvss_version": "3.1",
                "cvss_provenance": "NVD",
                "source_identifier": "nvd@nist.gov",
            }
            for idx in range(15)
        ]
        cache._sqlite_upsert(batch)
        found = cache._sqlite_get_one(f"CVE-2026-{tid:02d}05")
        assert found is not None
        assert found["id"] == f"CVE-2026-{tid:02d}05"

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(_worker, tid) for tid in range(8)]
        for fut in futs:
            fut.result()

    assert cache._sqlite_verify_signature() is True
    tampered_files = [p for p in ctx.paths.cache_dir.iterdir() if ".tampered." in p.name]
    assert tampered_files == []

    # Fresh instance verifies signature and reads records from all parallel writers
    warm = NVDFeedCache(ctx)
    assert warm._sqlite_verify_signature() is True
    assert warm.get("CVE-2024-1010")["found"] is True
    assert warm.get("CVE-2026-0705")["found"] is True


# ---------------------------------------------------------------------------
# F-017: Scoring rejects NaN/Inf, locks score_memo on read & write, sets V3 risk_score
# ---------------------------------------------------------------------------

def test_scoring_rejects_nan_inf_locks_memo_and_sets_v3_risk_score(tmp_path: Path) -> None:
    for bad in (float("nan"), float("inf"), float("-inf"), True, False):
        assert scoring_safe_float(bad) is None

    policy = ScoringPolicyV1(
        epss_scale=10.0,
        epss_min=0.0,
        epss_max=1.0,
        kev_evd=10.0,
        exploit_evd=5.0,
        band_critical=12.0,
        band_high=8.0,
        band_medium=4.0,
        band_low=1.0,
        asset_aggregation="max",
        w_epss_high=1.5,
        w_epss_medium=1.2,
        w_kev=1.0,
        w_exploit=1.0,
        max_raw_risk=30.0,
        max_op_risk=10.0,
    )
    sp = ScoringPass(policy)
    pol_vals = sp._policy_values()

    # NaN CVSS + Inf EPSS must NOT poison KEV score into NaN/"Informational"
    raw, reasons = _score_signal_components_from_policy_values(
        kev=True,
        exploit=False,
        cvss=float("nan"),
        epss=float("inf"),
        policy_values=pol_vals,
    )
    assert math.isfinite(raw)
    assert raw == pytest.approx(10.0)
    assert "KEV Present" in reasons

    comp = _score_components_from_policy(
        {"kev": True, "exploit": False, "cvss": float("nan"), "epss": float("nan"), "nmap_open_port": False},
        pol_vals,
    )
    assert comp is not None
    c_raw, c_op, c_band, _c_reason, _c_trace = comp
    assert math.isfinite(c_raw) and math.isfinite(c_op)
    assert c_band == "High"

    # Non-finite CVSS alone with no other signal returns None (gated out)
    assert _score_components_from_policy(
        {"kev": False, "exploit": False, "cvss": float("nan"), "epss": None, "nmap_open_port": False},
        pol_vals,
    ) is None
    assert _score_components_from_policy(
        {"kev": False, "exploit": False, "cvss": None, "epss": None, "whole_cve_raw": float("nan")},
        pol_vals,
    ) is None

    # _preview_cve_record ignores NaN CVSS and returns None when no finite positive signal exists
    assert sp._preview_cve_record({"cve_id": "CVE-2026-0001", "resolved_cvss_score": float("nan")}) is None
    prev_kev = sp._preview_cve_record(
        {"cve_id": "CVE-2026-0002", "resolved_cvss_score": float("nan"), "cisa_kev": True}
    )
    assert prev_kev is not None
    assert math.isfinite(prev_kev["raw_score"]) and prev_kev["cvss_score"] is None

    # Verify _score_one_with_memo acquires _memo_lock on BOTH cache miss (read+write) and cache hit (read)
    class _TrackingLock:
        def __init__(self) -> None:
            self._inner = threading.Lock()
            self.acquires = 0

        def __enter__(self) -> "_TrackingLock":
            self._inner.acquire()
            self.acquires += 1
            return self

        def __exit__(self, *args: Any) -> bool:
            self._inner.release()
            return False

    tracker = _TrackingLock()
    sp._memo_lock = tracker  # type: ignore[assignment]
    memo: Dict[Any, Any] = {}
    f_memo = Finding(
        finding_id="FM-1",
        vuln_id="VM-1",
        title="Memo test",
        description="Memo test",
        severity="High",
        cves=["CVE-2026-0003"],
        cvss_score=7.5,
        asset_id="A-1",
    )
    attrs = {"kev": False, "exploit": False, "cvss": 7.5, "epss": 0.1, "nmap_open_port": False}
    sf1 = sp._score_one_with_memo(f_memo, "A-1", attrs, memo)
    assert sf1 is not None
    assert tracker.acquires == 2  # locked read (miss) + locked write
    sf2 = sp._score_one_with_memo(f_memo, "A-1", attrs, memo)
    assert sf2 is not None
    assert tracker.acquires == 3  # locked read (hit)

    # ScoringV3Pass._run_scan_result sets f.risk_score == f.operational_score (not None)
    ctx = _make_ctx(tmp_path)
    f_v3 = Finding(
        finding_id="FV3-1",
        vuln_id="VV3-1",
        title="V3 ScanResult Score Test",
        description="Remote code execution",
        severity="Critical",
        cves=["CVE-2026-0099"],
        cvss_score=9.8,
        epss_score=0.85,
        cisa_kev=True,
        asset_id="AV3-1",
    )
    scan = ScanResult(
        scan_metadata=ScanMetaData(
            source="unit",
            scan_date=datetime.now(timezone.utc),
            asset_count=1,
            vulnerability_count=1,
        ),
        assets=[Asset(hostname="edge-01", ip_address="203.0.113.10", asset_id="AV3-1", findings=[f_v3])],
    )
    v3_res = ScoringV3Pass().run(ctx, scan)
    assert v3_res is not None
    assert f_v3.operational_score is not None
    assert f_v3.risk_score == f_v3.operational_score
    assert math.isfinite(f_v3.risk_score)


# ---------------------------------------------------------------------------
# F-018: TopN sequential & worker parity for ip_is_private_no_public_ports
# ---------------------------------------------------------------------------

def test_topn_sequential_and_worker_parity_ip_is_private_no_public_ports() -> None:
    cfg, issues = validate_and_normalize_semantics(_valid_triage_raw_config())
    assert issues == [] and cfg is not None

    topn = TopNPass(cfg)
    pred = ParsedPredicate(name="ip_is_private_no_public_ports")

    inference_cfg_dict = {
        "thresholds": {
            "low": cfg.inference.confidence_thresholds.low,
            "medium": cfg.inference.confidence_thresholds.medium,
            "high": cfg.inference.confidence_thresholds.high,
        },
        "public_service_ports": list(cfg.inference.public_service_ports),
        "finding_text_min_token_matches": cfg.inference.finding_text_min_token_matches,
        "finding_text_title_weight": cfg.inference.finding_text_title_weight,
        "finding_text_description_weight": cfg.inference.finding_text_description_weight,
        "finding_text_plugin_output_weight": cfg.inference.finding_text_plugin_output_weight,
        "finding_text_max_weighted_hits": cfg.inference.finding_text_max_weighted_hits,
        "finding_text_diminishing_factors": cfg.inference.finding_text_diminishing_factors,
        "finding_text_conflict_tokens": cfg.inference.finding_text_conflict_tokens,
        "finding_text_conflict_penalty": cfg.inference.finding_text_conflict_penalty,
        "rules": [
            {
                "rule_id": r.rule_id,
                "enabled": r.enabled,
                "tag": r.tag,
                "weight": r.weight,
                "predicate_name": r.predicate.name,
                "predicate_ports": r.predicate.ports,
                "predicate_tokens": r.predicate.tokens,
                "evidence": r.evidence,
            }
            for r in cfg.inference.rules
        ],
    }

    cases = [
        ("10.0.0.5", (5432,), True),      # private IP, no public ports -> match
        ("10.0.0.5", (443, 5432), False), # private IP, has public port 443 -> no match
        ("93.184.216.34", (5432,), False), # public IP -> no match
    ]
    for ip, ports, expected_match in cases:
        seq_match = topn._predicate_matches(pred, ip, "host-a", "high", set(ports), "", "", set())
        wrk_match = _predicate_matches_worker(
            "ip_is_private_no_public_ports",
            (),
            (),
            ip,
            "host-a",
            "high",
            set(ports),
            set(cfg.inference.public_service_ports_set),
            "",
            "",
            set(),
            cfg.inference.finding_text_min_token_matches,
        )
        assert seq_match is expected_match
        assert wrk_match is expected_match

        obs = AssetObservation(asset_id="A-1", ip=ip, hostname="host-a", criticality="high", open_ports=ports)
        seq_inf = asdict(topn._infer_exposure(obs))
        wrk_inf = _infer_exposure_worker(
            {
                "ip": ip,
                "hostname": "host-a",
                "criticality": "high",
                "open_ports": ports,
                "finding_text_blob": "",
                "finding_title_blob": "",
                "finding_description_blob": "",
                "finding_plugin_output_blob": "",
            },
            inference_cfg_dict,
        )
        assert seq_inf == wrk_inf


# ---------------------------------------------------------------------------
# F-019: Non-finite & bool rejected fail-closed across triage, calibration, pre_kev
# ---------------------------------------------------------------------------

def test_nonfinite_rejected_fail_closed_across_triage_calibration_prekev() -> None:
    # 1. TN_triage_semantics
    mutations = [
        lambda c: c["topn"].__setitem__("decay", [1.0, float("nan")]),
        lambda c: c["topn"].__setitem__("decay", [1.0, float("inf")]),
        lambda c: c["topn"].__setitem__("decay", [True, 0.5]),
        lambda c: c["topn"].__setitem__("max_assets", True),
        lambda c: c["inference"].__setitem__("confidence_thresholds", {"low": False, "medium": 2, "high": 4}),
        lambda c: c["inference"].__setitem__("public_service_ports", [True]),
        lambda c: c["inference"].__setitem__("finding_text_diminishing_factors", [1.0, float("nan")]),
        lambda c: c["inference"]["rules"][0].__setitem__("weight", True),
        lambda c: c["aci"].__setitem__("min_confidence", float("nan")),
        lambda c: c["aci"].__setitem__("max_uplift", float("inf")),
        lambda c: c["aci"]["exploit_boost"].__setitem__("weight", True),
        lambda c: c["aci"]["capability_rules"][0].__setitem__("weight", float("-inf")),
        lambda c: c["triage_policy"].__setitem__("oal2_min_aci_confidence", float("nan")),
    ]
    for mutate in mutations:
        raw = _valid_triage_raw_config()
        mutate(raw)
        cfg, issues = validate_and_normalize_semantics(raw)
        assert cfg is None
        assert len(issues) >= 1

    # 2. ml/calibration.py
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            sigmoid(bad)
        with pytest.raises(ValueError):
            logit(bad)
        with pytest.raises(ValueError):
            compute_brier_score([0, 1], [0.2, bad])
        with pytest.raises(ValueError):
            compute_brier_score([0, bad], [0.2, 0.8])  # type: ignore[list-item]
        with pytest.raises(ValueError):
            compute_ece([0, 1], [0.2, bad])
        with pytest.raises(ValueError):
            compute_ece([0, bad], [0.2, 0.8])  # type: ignore[list-item]
        with pytest.raises(ValueError):
            compute_roc_auc([0, 1], [0.2, bad])
        with pytest.raises(ValueError):
            compute_roc_auc([1, 1], [0.2, bad])  # single-class early-return must NOT hide NaN/Inf
        with pytest.raises(ValueError):
            compute_pr_auc([0, 1], [0.2, bad])
        with pytest.raises(ValueError):
            compute_pr_auc([0, 0], [0.2, bad])  # zero-positive early-return must NOT hide NaN/Inf
        with pytest.raises(ValueError):
            fit_platt_scaler([0.1, bad], [0, 1])
        with pytest.raises(ValueError):
            evaluate_calibration([0, 1], [0.2, bad])

    # 3. ml/pre_kev.py:_clamp_prob
    for bad in (float("nan"), float("inf"), float("-inf"), True, False):
        assert _clamp_prob(bad) is None  # type: ignore[arg-type]
    assert _clamp_prob(0.25) == pytest.approx(0.25)
    assert _clamp_prob(50.0) == pytest.approx(0.50)


# ---------------------------------------------------------------------------
# F-020: FeedCacheManager.is_fresh & _iso_to_dt naive & future timestamps
# ---------------------------------------------------------------------------

def test_feed_cache_is_fresh_and_iso_to_dt_handle_naive_and_future_timestamps(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    fc = ctx.services.feed_cache
    assert fc is not None

    fc.write_atomic(
        "epss",
        b"cve,epss\nCVE-2026-0001,0.5\n",
        source_url="https://example.test/epss.csv",
        mode="Online",
        validated=False,
        checksum_src="Local",
    )
    _, _, meta_path = fc.resolve("epss")
    assert meta_path is not None

    # Naive timestamp fails closed (returns False, no TypeError)
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["last_updated"] = "2026-12-07T12:00:00"
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    assert fc.is_fresh("epss") is False

    # Far-future timestamp (>300s skew) fails closed even with negative (offline) TTL
    meta["last_updated"] = "2099-01-01T00:00:00Z"
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    assert fc.is_fresh("epss") is False
    fc_offline = FeedCacheManager(
        cache_dir=fc.cache_dir,
        pfh=fc.pfh,
        logger=fc.logger,
        specs=fc.specs,
        policy=FeedCachePolicy(default_ttl_hours=-1, ttl_hours={"epss": -1}),
        nvd_feeds_dir=fc.nvd_feeds_dir,
    )
    assert fc_offline.is_fresh("epss") is False

    # Valid current UTC timestamp is fresh
    meta["last_updated"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    meta_path.write_text(json.dumps(meta), encoding="utf-8")
    assert fc.is_fresh("epss") is True

    # _iso_to_dt normalizes naive datetimes to UTC so comparisons never raise TypeError
    naive_dt = fc._iso_to_dt("2026-12-07T12:00:00")
    aware_dt = fc._iso_to_dt("2026-12-07T12:00:00Z")
    assert naive_dt is not None and aware_dt is not None
    assert naive_dt.tzinfo == timezone.utc
    assert naive_dt <= aware_dt
    assert aware_dt <= naive_dt


# ---------------------------------------------------------------------------
# F-021: BaseParser._smart_chunk_lines & _summarize_plugin_output
# ---------------------------------------------------------------------------

def test_smart_chunk_lines_long_first_line_and_whitespace_output() -> None:
    long_line = "A" * 400
    chunks = BaseParser._smart_chunk_lines(f"{long_line}\nSecond line here", max_chunk_len=350)
    assert chunks[0] == long_line
    assert all(c.strip() for c in chunks)

    summary, evidence = BaseParser._summarize_plugin_output(f"{long_line}\nSecond line here")
    assert summary == long_line
    assert evidence[0] == long_line

    for empty_val in (None, "", "   \n\t\r  "):
        s, ev = BaseParser._summarize_plugin_output(empty_val)
        assert s == "SENTINEL:No_Plugin_Output"
        assert ev == ["SENTINEL:No_Plugin_Output_Src"]


# ---------------------------------------------------------------------------
# F-023: Explicit _fmt_pct (scaled %) vs _fmt_ratio_pct (unitless ratio)
# ---------------------------------------------------------------------------

def test_fmt_pct_handles_sub_one_pct_and_over_one_ratio() -> None:
    from vulnparse_pin.reporting.renderer import (
        _build_jinja_env,
        _fmt_pct,
        _fmt_ratio_pct,
        render_simulation_markdown,
    )

    assert _fmt_pct(0.5) == "0.5%"
    assert _fmt_pct(54.9) == "54.9%"
    assert _fmt_pct(150.0) == "150.0%"
    assert _fmt_pct(None) == "N/A"
    assert _fmt_pct(float("nan")) == "N/A"
    assert _fmt_pct(True) == "N/A"

    assert _fmt_ratio_pct(0.005) == "0.5%"
    assert _fmt_ratio_pct(0.5) == "50.0%"
    assert _fmt_ratio_pct(1.0) == "100.0%"
    assert _fmt_ratio_pct(1.5) == "150.0%"
    assert _fmt_ratio_pct(None) == "N/A"

    env = _build_jinja_env()
    assert "fmt_pct" in env.filters
    assert "fmt_ratio_pct" in env.filters
    assert env.from_string("{{ 0.5 | fmt_pct }}").render() == "0.5%"
    assert env.from_string("{{ 0.005 | fmt_ratio_pct }}").render() == "0.5%"
    assert env.from_string("{{ 1.5 | fmt_ratio_pct }}").render() == "150.0%"

    sim_md = render_simulation_markdown(
        {
            "run_id": "run-pct-test",
            "before": {"finding_count": 10, "total_operational_risk": 200.0},
            "after": {"finding_count": 9, "total_operational_risk": 199.0},
            "delta": {"finding_count": 1, "total_operational_risk": 1.0},
            "risk_reduction_pct": 0.5,
            "goal_summary": {"goal": "risk-pct", "goal_met": False, "target_risk_pct": 0.8, "selected_count": 1},
            "selected_actions": [
                {
                    "rank": 1,
                    "action_id": "ACT-001",
                    "action_type": "package_upgrade",
                    "title": "Patch small risk item",
                    "target_key": "pkg:demo",
                    "finding_count": 1,
                    "asset_count": 1,
                    "kev_count": 0,
                    "p1_count": 0,
                    "pre_kev_count": 0,
                    "operational_risk_reduced": 1.0,
                    "cumulative_risk_share": 0.005,
                }
            ],
        }
    )
    assert "(0.5%)" in sim_md
    assert "(target 0.8%)" in sim_md
    assert "| 0.5% |" in sim_md
    assert "50.0%" not in sim_md


# ---------------------------------------------------------------------------
# F-024: OpenVAS fallback sig prefix & Qualys pending buffer fail-closed
# ---------------------------------------------------------------------------

def test_openvas_fallback_sig_prefixed_and_qualys_pending_buffer_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from vulnparse_pin.parsers import qualys_parser as qp_mod
    from vulnparse_pin.parsers.openvasXML_parser import OpenVASXMLParser
    from vulnparse_pin.parsers.qualys_parser import QualysXMLParser

    ctx = _make_ctx(tmp_path)

    # OpenVAS result without <nvt oid=...> emits "openvas:No_SigID"
    openvas_xml = tmp_path / "openvas_no_oid.xml"
    openvas_xml.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<report>
  <results>
    <result id="res-1">
      <name>Missing OID Finding</name>
      <host>192.0.2.15</host>
      <port>443/tcp</port>
      <threat>High</threat>
      <severity>7.5</severity>
      <description>Finding without NVT OID.</description>
    </result>
  </results>
</report>
""",
        encoding="utf-8",
    )
    ov_parser = OpenVASXMLParser(ctx, filepath=str(openvas_xml))
    batches = list(ov_parser.iter_batches())
    assert len(batches) == 1 and len(batches[0]) == 1
    assert batches[0][0]["scanner_sig"] == "openvas:No_SigID"

    # Qualys pending_vulns enforces _MAX_HOST_ITEM_BUFFER fail-closed (never drops)
    assert hasattr(qp_mod, "_MAX_HOST_ITEM_BUFFER")
    assert qp_mod._MAX_HOST_ITEM_BUFFER == 50_000
    monkeypatch.setattr(qp_mod, "_MAX_HOST_ITEM_BUFFER", 3)

    def _build_qualys_pending_xml(vuln_count: int) -> str:
        vulns = "\n".join(
            f"<VULN><QID>{1000 + i}</QID><TITLE>Pending {i}</TITLE><SEVERITY>4</SEVERITY></VULN>"
            for i in range(vuln_count)
        )
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<SCAN><ASSET>\n"
            f"{vulns}\n"
            "<IP>192.0.2.50</IP>\n"
            "</ASSET></SCAN>\n"
        )

    # At limit (3 pending vulns before <IP>) -> succeeds and preserves all 3
    ok_xml = tmp_path / "qualys_pending_ok.xml"
    ok_xml.write_text(_build_qualys_pending_xml(3), encoding="utf-8")
    ok_recs = [r for b in QualysXMLParser(ctx, filepath=str(ok_xml)).iter_batches() for r in b]
    assert len(ok_recs) == 3

    # Above limit (4 pending vulns before <IP>) -> fails closed with ValueError
    overflow_xml = tmp_path / "qualys_pending_overflow.xml"
    overflow_xml.write_text(_build_qualys_pending_xml(4), encoding="utf-8")
    with pytest.raises(ValueError, match="safety limit"):
        list(QualysXMLParser(ctx, filepath=str(overflow_xml)).iter_batches())
