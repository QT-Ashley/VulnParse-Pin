# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Round 2 Phase 1.4 Adversarial Gate Tests (R2B-007, R2B-008, R2B-009, R2B-013, R2B-014)."""

from __future__ import annotations

import contextlib
import csv
from dataclasses import replace as dc_replace
from datetime import datetime
import gzip
import io
import itertools
import json
import math
import os
from pathlib import Path
import socket
import sqlite3
import stat
import struct
from types import SimpleNamespace
from typing import Any
import zipfile

import pytest

from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import (
    Asset,
    FeedCachePolicy,
    FeedSpec,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
    WebhookEndpointConfig,
    WebhookRuntimeConfig,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import DerivedContext, DerivedPassResult, PassMeta
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.parsers.nessus_csv_parser import NessusCSVParser
from vulnparse_pin.parsers.nuclei_jsonl_parser import NucleiJSONLParser
from vulnparse_pin.parsers.openvasXML_parser import OpenVASXMLParser
from vulnparse_pin.parsers.qualys_csv_parser import QualysCSVParser
from vulnparse_pin.parsers.sarif_parser import SarifParser
from vulnparse_pin.utils import enricher as enricher_mod
from vulnparse_pin.utils import osv_enrichment as osv_mod
from vulnparse_pin.utils import runmanifest as rm_mod
from vulnparse_pin.utils import webhook_delivery as wh_mod
from vulnparse_pin.utils.cve_selector import select_authoritative_cve
from vulnparse_pin.utils.enricher import (
    EPSSFeedCache,
    _normalize_confidence_policy,
    _score_confidence_from_sources,
    enrich_scan_results,
    load_epss,
)
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource, OSVSecurityError
from vulnparse_pin.utils.webhook_delivery import _spool_delivery, emit_configured_webhooks


def _recording_logger() -> tuple[Any, list[str]]:
    infos: list[str] = []
    logger = SimpleNamespace(
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        debug=lambda *a, **k: None,
        error=lambda *a, **k: None,
        exception=lambda *a, **k: None,
        phase=lambda *a, **k: None,
        print_info=lambda msg, *a, **k: infos.append(str(msg)),
        print_warning=lambda *a, **k: None,
        print_success=lambda *a, **k: None,
        print_error=lambda *a, **k: None,
    )
    return logger, infos


def _make_ctx(
    root: Path,
    *,
    forbid_symlinks_read: bool = True,
    global_config: dict[str, Any] | None = None,
    webhook_config: WebhookRuntimeConfig | None = None,
) -> tuple[RunContext, list[str]]:
    logger, infos = _recording_logger()
    cache_dir = root / "cache"
    nvd_dir = cache_dir / "nvd"
    out_dir = root / "out"
    log_dir = root / "logs"
    for d in (cache_dir, nvd_dir, out_dir, log_dir):
        d.mkdir(parents=True, exist_ok=True)

    pfh = PermFileHandler(
        logger=logger,
        root_dir=root,
        allowed_roots=[root],
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
        forbid_symlinks_read=forbid_symlinks_read,
        forbid_symlinks_write=True,
    )
    paths = dc_replace(
        AppPaths.resolve(portable=True),
        base_dir=root,
        cache_dir=cache_dir,
        nvd_feeds_dir=nvd_dir,
        log_dir=log_dir,
        output_dir=out_dir,
    )
    specs = {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
    }
    policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 6, "kev": 24, "exploit_db": 24})
    fc = FeedCacheManager(
        cache_dir=cache_dir,
        pfh=pfh,
        logger=logger,
        specs=specs,
        policy=policy,
        nvd_feeds_dir=nvd_dir,
    )
    services = Services(
        feed_cache=fc,
        ledger=LedgerService(),
        webhook_config=webhook_config,
        global_config=global_config or {},
    )
    ctx = RunContext(paths=paths, pfh=pfh, logger=logger, services=services)
    return ctx, infos


# ---------------------------------------------------------------------------
# 1. R2B-007: OSV prune orphan cleanup, pre-stat PFH symlink gate,
#    zero-header zip-bomb enforcement, corrupt UTF-8 JSON handling,
#    and atomic 0o600 creation of .sig.json + webhook spool files
# ---------------------------------------------------------------------------


def test_osv_zero_header_zip_bomb_pre_pfh_symlink_and_atomic_0600_sig(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r2-phase1-secret")

    # 1. _sqlite_prune removes orphans across osv_cve_index, osv_ghsa_index, osv_package_index
    prune_root = tmp_path / "prune_case"
    prune_cfg = {"enrichment": {"osv_cache": {"sqlite_max_rows": 1, "sqlite_max_age_hours": 0}}}
    prune_ctx, _ = _make_ctx(prune_root, global_config=prune_cfg)
    osv_prune = OSVEnrichmentSource(prune_ctx)
    adv_old = {
        "id": "PYSEC-2026-0001",
        "aliases": ["CVE-2026-1001", "GHSA-aaaa-bbbb-cccc"],
        "summary": "older advisory",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "oldpkg"}}],
    }
    adv_new = {
        "id": "PYSEC-2026-0002",
        "aliases": ["CVE-2026-1002", "GHSA-dddd-eeee-ffff"],
        "summary": "newer advisory",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "newpkg"}}],
    }
    osv_prune._sqlite_upsert_advisories([adv_old, adv_new])
    with contextlib.closing(sqlite3.connect(osv_prune._sqlite_path)) as conn:
        adv_ids = {r[0] for r in conn.execute("SELECT osv_id FROM osv_advisories").fetchall()}
        cve_ids = {r[0] for r in conn.execute("SELECT osv_id FROM osv_cve_index").fetchall()}
        ghsa_ids = {r[0] for r in conn.execute("SELECT osv_id FROM osv_ghsa_index").fetchall()}
        pkg_ids = {r[0] for r in conn.execute("SELECT osv_id FROM osv_package_index").fetchall()}
    assert len(adv_ids) == 1
    assert cve_ids == adv_ids
    assert ghsa_ids == adv_ids
    assert pkg_ids == adv_ids

    # 2. Pre-stat PFH check rejects symlinked .zip even after real .zip is warm-cached
    sym_root = tmp_path / "sym_case"
    sym_ctx, _ = _make_ctx(sym_root, forbid_symlinks_read=True)
    real_zip = sym_root / "osv_valid.zip"
    with zipfile.ZipFile(real_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("PYSEC-2026-0001.json", json.dumps(adv_old))

    osv_sym = OSVEnrichmentSource(sym_ctx)
    assert osv_sym.load_offline(db_path=str(real_zip), target_cves={"CVE-2026-1001"}) is True
    link_zip = sym_root / "osv_symlink.zip"
    link_zip.symlink_to(real_zip)
    with pytest.raises(FilePathError, match="symlink"):
        osv_sym.load_offline(db_path=str(link_zip), target_cves={"CVE-2026-1001"})

    # 3a. Forged ZIP_DEFLATED header with compress_size=0 and file_size=0 fails closed
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("bomb.json", b" " * (2 * 1024 * 1024) + b"{}")
    raw_zip = bytearray(bomb_buf.getvalue())
    cd_off = raw_zip.find(b"PK\x01\x02")
    assert cd_off > 0
    zero_both = bytearray(raw_zip)
    struct.pack_into("<II", zero_both, 18, 0, 0)
    struct.pack_into("<II", zero_both, cd_off + 20, 0, 0)
    zero_both_path = sym_root / "zero_both_bomb.zip"
    zero_both_path.write_bytes(zero_both)
    with pytest.raises(OSVSecurityError):
        OSVEnrichmentSource(sym_ctx, max_zip_ratio=50).load_offline(db_path=str(zero_both_path))

    # 3b. Forged ZIP_DEFLATED header with file_size=0 and non-empty compress_size fails closed
    zero_uncomp = bytearray(raw_zip)
    struct.pack_into("<I", zero_uncomp, 22, 0)
    struct.pack_into("<I", zero_uncomp, cd_off + 24, 0)
    zero_uncomp_path = sym_root / "zero_uncomp_bomb.zip"
    zero_uncomp_path.write_bytes(zero_uncomp)
    with pytest.raises(OSVSecurityError):
        OSVEnrichmentSource(sym_ctx, max_zip_ratio=50).load_offline(db_path=str(zero_uncomp_path))

    # 3c. Streaming zero-header expansion (even on ZIP_STORED) enforces ratio cap fail-closed
    class _FakeZeroStreamZip:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            zi = zipfile.ZipInfo("stream_bomb.json")
            zi.compress_type = zipfile.ZIP_STORED
            zi.compress_size = 0
            zi.file_size = 0
            self._zi = zi

        def __enter__(self) -> "_FakeZeroStreamZip":
            return self

        def __exit__(self, *_a: Any) -> bool:
            return False

        def infolist(self) -> list[zipfile.ZipInfo]:
            return [self._zi]

        def open(self, *_a: Any, **_kw: Any) -> io.BytesIO:
            return io.BytesIO(b"A" * (2 * 1024 * 1024))

    dummy_zip = sym_root / "stream_zero.zip"
    dummy_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    monkeypatch.setattr(osv_mod.zipfile, "ZipFile", _FakeZeroStreamZip)
    with pytest.raises(OSVSecurityError, match="ratio"):
        OSVEnrichmentSource(sym_ctx, max_zip_ratio=50).load_offline(db_path=str(dummy_zip))
    monkeypatch.undo()
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "r2-phase1-secret")

    # 4. Corrupt non-UTF8 .json inside OSV directory skipped cleanly at load_offline
    dir_root = tmp_path / "dir_case"
    dir_ctx, _ = _make_ctx(dir_root)
    osv_dir = dir_root / "osv_feed"
    osv_dir.mkdir(parents=True, exist_ok=True)
    (osv_dir / "01_corrupt_utf8.json").write_bytes(b"\xff\xfe\x80\x81not-utf8")
    (osv_dir / "02_valid.json").write_text(json.dumps(adv_new), encoding="utf-8")
    osv_dir_src = OSVEnrichmentSource(dir_ctx)
    assert osv_dir_src.load_offline(db_path=str(osv_dir)) is True
    assert len(osv_dir_src.lookup_by_cve("CVE-2026-1002")) == 1

    # 5. Atomic 0o600 creation of .sig.json (OSV + EPSS) and webhook spool files under umask(0o000)
    if os.name == "posix":
        perm_root = tmp_path / "perm_case"
        wh_cfg = WebhookRuntimeConfig(
            enabled=True,
            endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/vpp", oal_filter="all"),),
            allow_spool=True,
        )
        perm_ctx, _ = _make_ctx(perm_root, webhook_config=wh_cfg)
        recorded_opens: list[tuple[str, int, int]] = []
        real_open = os.open

        def _spy_open(path: Any, flags: int, mode: int = 0o777, *args: Any, **kwargs: Any) -> int:
            recorded_opens.append((str(path), flags, mode))
            return real_open(path, flags, mode, *args, **kwargs)

        old_umask = os.umask(0o000)
        try:
            monkeypatch.setattr(os, "open", _spy_open)
            osv_perm = OSVEnrichmentSource(perm_ctx)
            epss_perm = EPSSFeedCache(perm_ctx)
            spool_file = _spool_delivery(
                perm_ctx,
                payload={"event": "test"},
                endpoint=wh_cfg.endpoints[0],
                error_text="simulated failure",
            )
        finally:
            os.umask(old_umask)

        osv_sig = Path(osv_perm._sqlite_sig_path)
        epss_sig = Path(epss_perm._sqlite_sig_path)
        for target_file in (osv_sig, epss_sig, spool_file):
            assert target_file.exists()
            assert stat.S_IMODE(os.lstat(target_file).st_mode) == 0o600

        sig_and_spool_opens = [
            (p, fl, m)
            for p, fl, m in recorded_opens
            if ".sig.json" in p or "webhook_" in p
        ]
        assert len(sig_and_spool_opens) >= 3
        for p, fl, m in sig_and_spool_opens:
            assert m == 0o600, f"Expected atomic 0o600 create mode for {p}, got {oct(m)}"
            assert bool(fl & os.O_CREAT)
            if hasattr(os, "O_NOFOLLOW"):
                assert bool(fl & os.O_NOFOLLOW)


# ---------------------------------------------------------------------------
# 2. R2B-008: select_authoritative_cve deterministic with NaN / Inf / bool
# ---------------------------------------------------------------------------


def test_select_authoritative_cve_deterministic_with_nan_inf_bool() -> None:
    meta = {
        "CVE-2026-0001": {"cisa_kev": False, "epss_score": float("nan"), "cvss_score": 9.8},
        "CVE-2026-0002": {"cisa_kev": False, "epss_score": float("inf"), "cvss_score": float("inf")},
        "CVE-2026-0003": {"cisa_kev": False, "epss_score": True, "cvss_score": True},
        "CVE-2026-0004": {"cisa_kev": False, "epss_score": 0.42, "cvss_score": 7.5},
        "CVE-2026-0005": {"cisa_kev": False, "epss_score": float("-inf"), "cvss_score": float("nan")},
    }
    keys = list(meta.keys())
    winners = {select_authoritative_cve(list(perm), meta) for perm in itertools.permutations(keys)}
    assert winners == {"CVE-2026-0004"}

    # Zero finite score (0.0) deterministically outranks NaN / Inf / bool (-1.0)
    zero_meta = {
        "CVE-2026-0100": {"cisa_kev": False, "epss_score": float("nan"), "cvss_score": float("nan")},
        "CVE-2026-0101": {"cisa_kev": False, "epss_score": True, "cvss_score": False},
        "CVE-2026-0102": {"cisa_kev": False, "epss_score": float("inf"), "cvss_score": float("-inf")},
        "CVE-2026-0103": {"cisa_kev": False, "epss_score": 0.0, "cvss_score": 0.0},
    }
    zero_winners = {
        select_authoritative_cve(list(perm), zero_meta)
        for perm in itertools.permutations(zero_meta.keys())
    }
    assert zero_winners == {"CVE-2026-0103"}


# ---------------------------------------------------------------------------
# 3. R2B-009: _canonical_json allow_nan=False, webhook payload NaN/bool
#    sanitization, and per-endpoint config/serialization isolation
# ---------------------------------------------------------------------------


def test_webhook_and_canonical_json_reject_nan_bool_and_isolate_bad_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. _canonical_json rejects NaN / Inf / -Inf in both runmanifest and webhook_delivery
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            rm_mod._canonical_json({"score": bad_val})
        with pytest.raises(ValueError):
            wh_mod._canonical_json({"score": bad_val})

    # 2. Webhook payload builder sanitizes NaN / Inf / bool scores into valid RFC 8259 JSON
    finding = Finding(
        finding_id="f-nan-1",
        vuln_id="v-1",
        title="Hostile Numeric Score Finding",
        description="test",
        severity="Critical",
        cves=["CVE-2026-9999"],
        epss_score=float("nan"),
        exploit_available=True,
        cisa_kev=True,
        asset_id="asset-1",
    )
    asset = Asset(hostname="host1", ip_address="198.51.100.10", asset_id="asset-1", findings=[finding])
    derived = DerivedContext()
    derived = derived.put(
        DerivedPassResult(
            meta=PassMeta(name="TopN", version="1.0", created_at_utc="2026-12-08T00:00:00Z"),
            data={
                "assets": [
                    {
                        "asset_id": "asset-1",
                        "rank": True,
                        "score": float("inf"),
                        "score_basis": "operational",
                        "inference": {"externally_facing_inferred": True},
                    }
                ],
                "global_top_findings": [
                    {
                        "finding_id": "f-nan-1",
                        "asset_id": "asset-1",
                        "score": True,
                        "operational_score": float("nan"),
                        "epss_score": float("inf"),
                        "risk_band": "Critical",
                        "port": True,
                        "proto": "tcp",
                    }
                ],
            },
        )
    )
    derived = derived.put(
        DerivedPassResult(
            meta=PassMeta(name="ACI", version="1.0", created_at_utc="2026-12-08T00:00:01Z"),
            data={
                "metrics": {"inferred_findings": True, "coverage_ratio": float("nan")},
                "finding_semantics": {"f-nan-1": {"confidence": float("inf"), "chain_candidates": ["c1"]}},
            },
        )
    )
    scan = ScanResult(
        scan_metadata=ScanMetaData(
            source="nessus",
            scan_date=datetime(2026, 12, 8),
            asset_count=1,
            vulnerability_count=1,
            source_file="scan.nessus",
        ),
        assets=[asset],
        derived=derived,
    )

    monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "webhook-test-secret")
    delivered: list[tuple[str, bytes]] = []

    class _OkResp:
        def __init__(self, url: str) -> None:
            self.status_code = 202
            self.url = url

        def raise_for_status(self) -> None:
            return None

    def _fake_post(url: str, data: bytes = b"", **_kwargs: Any) -> _OkResp:
        delivered.append((url, data))
        return _OkResp(url)

    monkeypatch.setattr(wh_mod.requests, "post", _fake_post)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 443)))
        ],
    )

    # 3. Bad per-endpoint configs (None max_payload_bytes -> TypeError, bad timeout_seconds -> ValueError)
    #    must NOT crash sibling endpoints.
    bad_ep_1 = SimpleNamespace(
        url="https://bad1.example.org/hook",
        enabled=True,
        oal_filter="all",
        max_payload_bytes=None,
    )
    bad_ep_2 = SimpleNamespace(
        url="https://bad2.example.org/hook",
        enabled=True,
        oal_filter="all",
        timeout_seconds="invalid-timeout",
    )
    good_ep = WebhookEndpointConfig(url="https://good.example.org/hook", enabled=True, oal_filter="all")
    wh_cfg = WebhookRuntimeConfig(
        enabled=True,
        endpoints=(bad_ep_1, bad_ep_2, good_ep),  # type: ignore[arg-type]
        max_retries=0,
        allow_spool=True,
    )
    ctx, _ = _make_ctx(tmp_path / "wh_case", webhook_config=wh_cfg)
    result = emit_configured_webhooks(
        ctx=ctx,
        scan_result=scan,
        scanner_input=Path("scan.nessus"),
        output_paths={},
    )
    assert result["failed"] == 2
    assert result["sent"] == 1
    assert result["spooled"] == 2
    assert [u for u, _ in delivered] == ["https://good.example.org/hook"]

    def _reject_const(token: str) -> Any:
        raise ValueError(f"Non-RFC8259 constant: {token}")

    parsed = json.loads(delivered[0][1].decode("utf-8"), parse_constant=_reject_const)
    tf = parsed["top_findings"][0]
    assert tf["score"] == 0.0 and not isinstance(tf["score"], bool)
    assert tf["operational_score"] is None
    assert tf["epss_score"] is None
    assert tf["port"] is None
    assert parsed["top_assets"][0]["score"] == 0.0
    assert parsed["top_assets"][0]["rank"] == 0
    assert parsed["aci_summary"]["coverage_ratio"] == 0.0
    assert parsed["aci_summary"]["inferred_findings"] == 0

    # 4. Canonicalization error on endpoint 1 is isolated from endpoint 2
    real_canon = wh_mod._canonical_json
    canon_calls = {"n": 0}

    def _flaky_canon(val: Any) -> str:
        canon_calls["n"] += 1
        if canon_calls["n"] == 1:
            raise ValueError("Out of range float values are not JSON compliant")
        return real_canon(val)

    monkeypatch.setattr(wh_mod, "_canonical_json", _flaky_canon)
    delivered.clear()
    wh_cfg_2 = WebhookRuntimeConfig(
        enabled=True,
        endpoints=(
            WebhookEndpointConfig(url="https://canon-fail.example.org/hook", enabled=True, oal_filter="all"),
            WebhookEndpointConfig(url="https://canon-ok.example.org/hook", enabled=True, oal_filter="all"),
        ),
        max_retries=0,
        allow_spool=False,
    )
    ctx2, _ = _make_ctx(tmp_path / "wh_canon_case", webhook_config=wh_cfg_2)
    res2 = emit_configured_webhooks(
        ctx=ctx2,
        scan_result=scan,
        scanner_input=Path("scan.nessus"),
        output_paths={},
    )
    assert res2["failed"] == 1
    assert res2["sent"] == 1
    assert [u for u, _ in delivered] == ["https://canon-ok.example.org/hook"]


# ---------------------------------------------------------------------------
# 4. R2B-013: Enricher preserves cvss==0.0, tracks NVD-only & PURL-only
#    OSV/GHSA hits, bounds local EPSS raw read, normalizes content_encoding,
#    and rejects bool in confidence policy coercion
# ---------------------------------------------------------------------------


def test_enricher_preserves_zero_cvss_tracks_purl_nvd_bounds_local_epss_and_rejects_bool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, infos = _make_ctx(tmp_path / "enr_case")

    # 1. cvss_score == 0.0 preserved & triggers baseline_risk_count; NVD-only & PURL-only hits set enriched=True
    f_zero_cvss = Finding(
        finding_id="F-ZERO",
        vuln_id="V-ZERO",
        title="Zero CVSS High Finding",
        description="demo",
        severity="High",
        cves=[],
        cvss_score=0.0,
        asset_id="A-1",
    )
    f_nvd_only = Finding(
        finding_id="F-NVD",
        vuln_id="V-NVD",
        title="NVD Only Finding",
        description="demo",
        severity="Medium",
        cves=["CVE-2026-2001"],
        asset_id="A-1",
    )
    f_osv_purl = Finding(
        finding_id="F-OSV",
        vuln_id="V-OSV",
        title="Package Finding Without CVE",
        description="demo",
        severity="High",
        cves=[],
        asset_id="A-1",
    )
    setattr(f_osv_purl, "package_purl", "pkg:pypi/requests-demo@1.0.0")

    f_ghsa_purl = Finding(
        finding_id="F-GHSA",
        vuln_id="V-GHSA",
        title="GHSA Package Finding Without CVE",
        description="demo",
        severity="Medium",
        cves=[],
        asset_id="A-1",
    )
    setattr(f_ghsa_purl, "package_purl", "pkg:npm/lodash-demo@1.0.0")

    f_unmatched = Finding(
        finding_id="F-NONE",
        vuln_id="V-NONE",
        title="Unmatched Finding",
        description="demo",
        severity="Low",
        cves=[],
        asset_id="A-1",
    )

    scan = ScanResult(
        scan_metadata=ScanMetaData(
            source="unit-test",
            scan_date=datetime(2026, 12, 8),
            asset_count=1,
            vulnerability_count=5,
        ),
        assets=[
            Asset(
                hostname="host1",
                ip_address="10.0.0.10",
                asset_id="A-1",
                findings=[f_zero_cvss, f_nvd_only, f_osv_purl, f_ghsa_purl, f_unmatched],
            )
        ],
    )

    class _StubNVD:
        def get(self, cve: str) -> dict[str, Any] | None:
            if cve == "CVE-2026-2001":
                return {
                    "found": True,
                    "cvss_score": 7.5,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "cvss_provenance": "NVD",
                }
            return None

    enrich_scan_results(
        ctx,
        scan,
        kev_data={},
        epss_data={},
        ghsa_data={},
        ghsa_package_data={"lodash-demo": [{"id": "GHSA-1111-2222-3333", "severity": "MEDIUM"}]},
        offline_mode=True,
        nvd_cache=_StubNVD(),
        osv_data={},
        osv_package_data={"requests-demo": [{"id": "PYSEC-2026-9999", "summary": "osv pkg hit"}]},
    )

    assert f_zero_cvss.cvss_score == 0.0
    assert any("Baseline Risk Adjustment: 1" in line for line in infos)
    assert f_nvd_only.enriched is True
    assert "nvd" in f_nvd_only.enrichment_sources
    assert f_osv_purl.enriched is True
    assert "osv" in f_osv_purl.enrichment_sources
    assert f_ghsa_purl.enriched is True
    assert "ghsa" in f_ghsa_purl.enrichment_sources
    assert f_unmatched.enriched is False

    # 2. Local load_epss bounds raw compressed file read BEFORE calling gzip.GzipFile
    epss_root = tmp_path / "epss_case"
    epss_ctx, _ = _make_ctx(epss_root)
    csv_body = (
        "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000\n"
        "cve,epss,percentile\n"
        + "".join(f"CVE-2026-{i:04d},0.12345,0.85000\n" for i in range(1, 50))
    ).encode("utf-8")
    big_gz = epss_root / "local_epss.csv.gz"
    big_gz.write_bytes(gzip.compress(csv_body))
    assert big_gz.stat().st_size > 64

    gzip_called = {"called": False}
    real_gzip_file = gzip.GzipFile

    def _forbid_gzip(*args: Any, **kwargs: Any) -> Any:
        gzip_called["called"] = True
        return real_gzip_file(*args, **kwargs)

    monkeypatch.setattr(enricher_mod, "MAX_REMOTE_FEED_BYTES", 64)
    monkeypatch.setattr(enricher_mod.gzip, "GzipFile", _forbid_gzip)
    with pytest.raises(RuntimeError, match="size limit"):
        load_epss(epss_ctx, path_url=str(big_gz), force_refresh=True, allow_regen=True)
    assert gzip_called["called"] is False

    # 3. Local load_epss writes normalized "content_encoding" metadata key (not "content-encoding")
    monkeypatch.setattr(enricher_mod, "MAX_REMOTE_FEED_BYTES", 200 * 1024 * 1024)
    monkeypatch.setattr(enricher_mod.gzip, "GzipFile", real_gzip_file)
    lookup = load_epss(epss_ctx, path_url=str(big_gz), force_refresh=True, allow_regen=True)
    assert "CVE-2026-0001" in lookup
    meta = epss_ctx.services.feed_cache.load_meta("epss")
    assert isinstance(meta, dict)
    assert meta.get("content_encoding") == "gzip"
    assert "content-encoding" not in meta

    # 4. Rejects bool values in confidence/weight coercion
    bool_policy = {
        "max_score": True,
        "base_scanner": False,
        "weights": {
            "nvd": True,
            "kev": False,
            "epss": True,
            "exploitdb": False,
            "ghsa": True,
            "osv": False,
        },
        "ghsa_signals": {
            "advisory_confidence_bonus": True,
            "max_advisory_confidence_bonus": False,
            "exploit_signal_confidence_bonus": True,
            "exploit_signal_on_high_severity": True,
        },
    }
    norm = _normalize_confidence_policy(bool_policy)
    assert norm["max_score"] == 100
    assert norm["base_scanner"] == 35
    assert norm["weights"]["nvd"] == 25
    assert norm["weights"]["kev"] == 15
    assert norm["weights"]["osv"] == 10
    assert norm["ghsa_signals"]["advisory_confidence_bonus"] == 3
    assert norm["ghsa_signals"]["max_advisory_confidence_bonus"] == 9
    assert norm["ghsa_signals"]["exploit_signal_confidence_bonus"] == 5
    assert norm["ghsa_signals"]["exploit_signal_on_high_severity"] is True

    raw_score, raw_evidence = _score_confidence_from_sources(["scanner", "nvd"], bool_policy)
    assert raw_evidence["base_scanner"] == 35
    assert raw_evidence["nvd"] == 0
    assert raw_evidence["max_score"] == 100
    assert raw_score == 35


# ---------------------------------------------------------------------------
# 5. R2B-014: SARIF & Nuclei reject NaN/Inf, OpenVAS clamps <nvt>-less
#    severity to [0.0, 10.0], Nessus/Qualys CSV restore csv.field_size_limit
#    and guard stream.seekable() before seek(0)
# ---------------------------------------------------------------------------


def test_parsers_reject_sarif_nan_clamp_openvas_sev_restore_csv_limit_and_guard_seek(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, _ = _make_ctx(tmp_path / "parser_case")

    # 1. SARIF rejects NaN / Infinity / -Infinity constants
    for const_tok in ("NaN", "Infinity", "-Infinity"):
        sarif_path = tmp_path / f"bad_{const_tok}.sarif"
        sarif_path.write_text(
            '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"results":'
            '[{"ruleId":"R1","message":{"text":"bad"},"properties":{"cvss_score":'
            + const_tok
            + "}}]}]}",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="non-standard JSON constant"):
            SarifParser(ctx, filepath=sarif_path).parse()

    # 2. Nuclei JSONL rejects NaN / Infinity lines (both detect_file and _stream_batches)
    nuclei_nan_only = tmp_path / "nan_only.jsonl"
    nuclei_nan_only.write_text(
        '{"template-id":"t-nan","host":"https://app.example.test","info":{"name":"Bad","severity":"high","classification":{"cvss-score":NaN}}}\n',
        encoding="utf-8",
    )
    score, _ = NucleiJSONLParser.detect_file(nuclei_nan_only, ctx=ctx)
    assert score == 0.0

    nuclei_mixed = tmp_path / "mixed_nan.jsonl"
    nuclei_mixed.write_text(
        '{"template-id":"t-nan","host":"https://app.example.test","info":{"name":"Bad","severity":"high","classification":{"cvss-score":NaN}}}\n'
        '{"template-id":"t-inf","host":"https://app.example.test","info":{"name":"BadInf","severity":"high","classification":{"cvss-score":Infinity}}}\n'
        '{"template-id":"t-ok","host":"https://app.example.test","info":{"name":"Valid","severity":"high","classification":{"cvss-score":7.5}}}\n',
        encoding="utf-8",
    )
    nuclei_batches = list(NucleiJSONLParser(ctx, filepath=nuclei_mixed).iter_batches())
    assert len(nuclei_batches) == 1
    assert len(nuclei_batches[0]) == 1
    assert nuclei_batches[0][0]["scanner_sig"] == "nuclei:t-ok"
    assert nuclei_batches[0][0]["degraded_input"] is True

    # 3. OpenVAS clamps <nvt>-less <severity> values to [0.0, 10.0] and rejects NaN/Inf
    openvas_xml = tmp_path / "openvas_nvtless_sev.xml"
    openvas_xml.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<report>
  <results>
    <result id="r-high"><name>OverMax</name><host>192.0.2.10</host><severity>99.5</severity><description>d</description></result>
    <result id="r-neg"><name>Negative</name><host>192.0.2.10</host><severity>-5.0</severity><description>d</description></result>
    <result id="r-nan"><name>NaNSev</name><host>192.0.2.10</host><severity>NaN</severity><description>d</description></result>
    <result id="r-inf"><name>InfSev</name><host>192.0.2.10</host><severity>Infinity</severity><description>d</description></result>
  </results>
</report>
""",
        encoding="utf-8",
    )
    ov_recs = [r for batch in OpenVASXMLParser(ctx, filepath=openvas_xml).iter_batches() for r in batch]
    by_title = {r["title"]: r["scanner_cvss_score"] for r in ov_recs}
    assert by_title["OverMax"] == 10.0
    assert by_title["Negative"] == 0.0
    assert by_title["NaNSev"] == 0.0
    assert by_title["InfSev"] == 0.0
    assert all(v is not None and math.isfinite(v) and 0.0 <= v <= 10.0 for v in by_title.values())

    # 4. Nessus CSV and Qualys CSV restore csv.field_size_limit and guard stream.seekable()
    orig_limit = csv.field_size_limit()
    sentinel_limit = 234567
    csv.field_size_limit(sentinel_limit)
    try:
        # Build >16 KiB CSVs so rows cross the 16384-byte sniff boundary on non-seekable streams
        nessus_rows = ["Plugin ID,CVE,CVSS v3.0 Base Score,Risk,Host,Protocol,Port,Name,Description"]
        for idx in range(260):
            nessus_rows.append(
                f"{10000 + idx},CVE-2026-{idx:04d},7.5,High,192.0.2.{(idx % 200) + 1},tcp,443,Finding {idx},{'X' * 70}"
            )
        nessus_bytes = ("\n".join(nessus_rows) + "\n").encode("utf-8")
        assert len(nessus_bytes) > 16384
        nessus_csv = tmp_path / "nessus_large.csv"
        nessus_csv.write_bytes(nessus_bytes)

        qualys_rows = ["IP,DNS,QID,Title,Severity,Port,Protocol,CVE ID,CVSS3.1 Base,Results"]
        for idx in range(260):
            qualys_rows.append(
                f"192.0.2.{(idx % 200) + 1},host{idx}.example,380{idx},Qualys Finding {idx},4,443,tcp,CVE-2026-{idx:04d},7.5,{'Y' * 70}"
            )
        qualys_bytes = ("\n".join(qualys_rows) + "\n").encode("utf-8")
        assert len(qualys_bytes) > 16384
        qualys_csv = tmp_path / "qualys_large.csv"
        qualys_csv.write_bytes(qualys_bytes)

        # Normal seekable parse restores csv.field_size_limit
        assert sum(len(b) for b in NessusCSVParser(ctx, filepath=nessus_csv).iter_batches()) == 260
        assert csv.field_size_limit() == sentinel_limit
        assert sum(len(b) for b in QualysCSVParser(ctx, filepath=qualys_csv).iter_batches()) == 260
        assert csv.field_size_limit() == sentinel_limit

        # Error path (NUL byte) also restores csv.field_size_limit
        bad_csv = tmp_path / "bad_nul.csv"
        bad_csv.write_bytes(b"Host,Name,Risk\n10.0.0.1,Bad\x00Row,High\n")
        with pytest.raises(ValueError, match="NUL"):
            list(NessusCSVParser(ctx, filepath=bad_csv).iter_batches())
        assert csv.field_size_limit() == sentinel_limit
        with pytest.raises(ValueError, match="NUL"):
            list(QualysCSVParser(ctx, filepath=bad_csv).iter_batches())
        assert csv.field_size_limit() == sentinel_limit

        # Non-seekable stream: seekable() -> False, seek() fails loudly if ever called
        class _NonSeekableBinaryStream:
            def __init__(self, data: bytes) -> None:
                self._bio = io.BytesIO(data)

            def __enter__(self) -> "_NonSeekableBinaryStream":
                return self

            def __exit__(self, *_a: Any) -> bool:
                self._bio.close()
                return False

            def seekable(self) -> bool:
                return False

            def seek(self, *_a: Any, **_kw: Any) -> int:
                raise AssertionError("seek() must not be called on a non-seekable stream")

            def read(self, size: int = -1) -> bytes:
                return self._bio.read(size)

            def __iter__(self) -> "_NonSeekableBinaryStream":
                return self

            def __next__(self) -> bytes:
                line = self._bio.readline()
                if not line:
                    raise StopIteration
                return line

        monkeypatch.setattr(
            NessusCSVParser,
            "_open_read",
            staticmethod(lambda *_a, **_kw: _NonSeekableBinaryStream(nessus_bytes)),
        )
        n_recs = [r for b in NessusCSVParser(ctx, filepath=nessus_csv).iter_batches() for r in b]
        assert len(n_recs) == 260
        assert n_recs[0]["title"] == "Finding 0"
        assert n_recs[-1]["title"] == "Finding 259"
        assert csv.field_size_limit() == sentinel_limit

        monkeypatch.setattr(
            QualysCSVParser,
            "_open_read",
            staticmethod(lambda *_a, **_kw: _NonSeekableBinaryStream(qualys_bytes)),
        )
        q_recs = [r for b in QualysCSVParser(ctx, filepath=qualys_csv).iter_batches() for r in b]
        assert len(q_recs) == 260
        assert q_recs[0]["title"] == "Qualys Finding 0"
        assert q_recs[-1]["title"] == "Qualys Finding 259"
        assert csv.field_size_limit() == sentinel_limit
    finally:
        csv.field_size_limit(orig_limit)
