# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit, integration, and adversarial gate test suite for VulnCheck KEV++ & ENISA EUVD overlays."""

from __future__ import annotations

import csv
import errno
import hashlib
import hmac
import io
import json
import logging
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

import duckdb
import pytest
import requests

from vulnparse_pin.cli.args import get_args
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.passes.Scoring.scoringPass import ScoringV3Pass
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.main import main as cli_main
from vulnparse_pin.mcp.tools import McpServerConfig, McpToolDispatcher
from vulnparse_pin.reporting.renderer import render_dossier_html, render_dossier_markdown
from vulnparse_pin.storage.db import VppDatabase, _load_schema_sql
from vulnparse_pin.storage.repositories import (
    _table_columns,
    ensure_v21_schema,
    get_finding_detail,
    get_run_summary_counts,
    query_findings_page,
    upsert_enrichment_snapshots,
)
from vulnparse_pin.utils import vulncheck_euvd as vc_euvd_mod
from vulnparse_pin.utils.vulncheck_euvd import (
    DEFAULT_CACHE_FILENAME,
    EUVD_EXPLOITED_BONUS,
    MAX_EXTENDED_INTEL_BONUS,
    MAX_SNAPSHOT_BYTES,
    VULNCHECK_KEV_BONUS,
    EuvdRecord,
    ExtendedIntelOverlay,
    VulnCheckEuvdCache,
    VulnCheckKevRecord,
    _PinnedIntelHTTPSAdapter,
    _read_bounded_http_response,
    compute_extended_intel_bonus,
    load_euvd_snapshot,
    load_vulncheck_kev_snapshot,
    refresh_euvd_online,
    refresh_vulncheck_kev_online,
)


_EXTENDED_INTEL_COLS = frozenset(
    {
        "in_vulncheck_kev",
        "vulncheck_ransomware",
        "euvd_id",
        "euvd_exploited",
        "euvd_score",
    }
)


@pytest.fixture(autouse=True)
def _isolated_xdg_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep XDG app paths and signing/auth environment variables fully isolated per test."""
    xdg_data = tmp_path / "xdg_data"
    xdg_config = tmp_path / "xdg_config"
    xdg_cache = tmp_path / "xdg_cache"
    xdg_data.mkdir(parents=True, exist_ok=True)
    xdg_config.mkdir(parents=True, exist_ok=True)
    xdg_cache.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg_data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_config))
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_cache))
    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    monkeypatch.delenv("VULNCHECK_API_TOKEN", raising=False)
    monkeypatch.delenv("VULNPARSE_PIN_PORTABLE", raising=False)


# ---------------------------------------------------------------------------
# Shared Offline Helpers (Zero External Network)
# ---------------------------------------------------------------------------


def _make_pfh(root: Path, *, logger_name: str = "vulnparse_pin.test.vulncheck_euvd") -> PermFileHandler:
    logger = logging.getLogger(logger_name)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return PermFileHandler(
        logger=logger,
        root_dir=root,
        allowed_roots=[root],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
        file_mode=0o600,
        dir_mode=0o700,
    )


def _make_synthetic_response(
    status_code: int,
    *,
    body: bytes = b"",
    headers: Optional[Dict[str, str]] = None,
    url: str = "https://api.vulncheck.com/v3/index/vulncheck-kev",
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.url = url
    if headers:
        resp.headers.update(headers)
    resp._content = body
    resp._content_consumed = True
    resp.raw = io.BytesIO(body)
    return resp


def _write_overlay_scan_fixture(work_dir: Path) -> Dict[str, Path]:
    """
    Create a deterministic offline multi-CVE Nessus scan fixture + CISA KEV + EPSS + assets.yaml
    + VulnCheck KEV++ + ENISA EUVD snapshots specifically calibrated to prove statutory boundaries:
      - CVE-2025-44100 (internet-facing): NOT in CISA KEV; IN VulnCheck KEV++ (Ransomware) + EUVD exploited (6.8)
      - CVE-2025-44200 (internet-facing): IN CISA KEV + VulnCheck KEV++ + EUVD exploited (7.5)
      - CVE-2025-44300 (internet-facing): NOT in CISA KEV; NOT in VulnCheck; EUVD exploited only (6.1)
      - CVE-2025-44400 (internal):        NOT in CISA KEV; NOT in VulnCheck; NOT in EUVD (clean control)
    All 4 CVEs use non-automatable, partial-impact CVSS 5.3 and low EPSS 0.005 (30th pct) so
    only statutory CISA KEV can elevate a finding to BOD 26-04 P1 3-day/14-day SLA.
    """
    work_dir.mkdir(parents=True, exist_ok=True)

    nessus_xml = """<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
  <Policy>
    <policyName>Extended Intel Statutory Boundary Fixture</policyName>
  </Policy>
  <Report name="Extended Intel Fixture">
    <ReportHost name="203.0.113.10">
      <HostProperties>
        <tag name="host-ip">203.0.113.10</tag>
        <tag name="host-fqdn">edge-api.acme.test</tag>
        <tag name="operating-system">Ubuntu 24.04 LTS</tag>
        <tag name="Credentialed_checks">yes</tag>
      </HostProperties>
      <ReportItem port="8443" svc_name="https-alt" protocol="tcp" severity="2" pluginID="710001" pluginName="Legacy TLS Parameter Validation Issue (CVE-2025-44100)" pluginFamily="General">
        <description>TLS handshake parameter validation issue in legacy protocol handler.</description>
        <solution>Upgrade protocol handler package during scheduled maintenance.</solution>
        <plugin_output>Observed legacy protocol handler version 2.1.0 on port 8443.</plugin_output>
        <cve>CVE-2025-44100</cve>
        <cwe>CWE-400</cwe>
        <cvss3_base_score>5.3</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L</cvss3_vector>
      </ReportItem>
      <ReportItem port="8444" svc_name="https-alt" protocol="tcp" severity="2" pluginID="710002" pluginName="Legacy Session State Validation Issue (CVE-2025-44200)" pluginFamily="General">
        <description>Legacy session state validation issue in gateway service.</description>
        <solution>Upgrade gateway service package per vendor advisory.</solution>
        <plugin_output>Observed gateway service version 3.4.0 on port 8444.</plugin_output>
        <cve>CVE-2025-44200</cve>
        <cwe>CWE-400</cwe>
        <cvss3_base_score>5.3</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L</cvss3_vector>
      </ReportItem>
      <ReportItem port="8445" svc_name="https-alt" protocol="tcp" severity="2" pluginID="710003" pluginName="Header Normalization Defect (CVE-2025-44300)" pluginFamily="General">
        <description>Minor header normalization defect in proxy parser module.</description>
        <solution>Apply proxy parser maintenance update.</solution>
        <plugin_output>Observed proxy parser version 1.8.2 on port 8445.</plugin_output>
        <cve>CVE-2025-44300</cve>
        <cwe>CWE-400</cwe>
        <cvss3_base_score>5.3</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L</cvss3_vector>
      </ReportItem>
    </ReportHost>
    <ReportHost name="10.20.1.50">
      <HostProperties>
        <tag name="host-ip">10.20.1.50</tag>
        <tag name="host-fqdn">internal-app.acme.test</tag>
        <tag name="operating-system">Ubuntu 24.04 LTS</tag>
        <tag name="Credentialed_checks">yes</tag>
      </HostProperties>
      <ReportItem port="8080" svc_name="http-alt" protocol="tcp" severity="2" pluginID="710004" pluginName="Configuration Metadata Formatting Defect (CVE-2025-44400)" pluginFamily="General">
        <description>Configuration metadata formatting defect in internal diagnostics helper.</description>
        <solution>Upgrade internal diagnostics helper to patched release.</solution>
        <plugin_output>Observed diagnostics helper version 1.0.4 on port 8080.</plugin_output>
        <cve>CVE-2025-44400</cve>
        <cwe>CWE-400</cwe>
        <cvss3_base_score>5.3</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L</cvss3_vector>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""
    scan_path = work_dir / "overlay_fixture.nessus"
    scan_path.write_text(nessus_xml, encoding="utf-8")

    assets_yaml = """version: v2
defaults:
  criticality: medium
  internet_facing: false
rules:
  - id: edge-api
    aliases:
      - "203.0.113.10"
      - "edge-api.acme.test"
    internet_facing: true
    criticality: medium
    owner: platform-sec@acme.test
    env:
      - prod
      - dmz
  - id: internal-app
    cidrs:
      - "10.20.0.0/16"
    internet_facing: false
    criticality: medium
    owner: core-infra@acme.test
    env:
      - prod
      - internal
"""
    assets_path = work_dir / "assets.yaml"
    assets_path.write_text(assets_yaml, encoding="utf-8")

    # CISA KEV contains ONLY CVE-2025-44200 (explicitly NOT CVE-2025-44100 or CVE-2025-44300)
    kev_payload = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities (Test Snapshot)",
        "catalogVersion": "2026.12.01",
        "dateReleased": "2026-12-01T00:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2025-44200",
                "vendorProject": "Acme",
                "product": "Edge Gateway",
                "vulnerabilityName": "Acme Edge Gateway Session Validation Vulnerability",
                "dateAdded": "2026-11-20",
                "shortDescription": "Session validation issue exploited in the wild.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2026-12-04",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }
    kev_path = work_dir / "cisa_kev.json"
    kev_path.write_text(json.dumps(kev_payload, indent=2), encoding="utf-8")

    epss_csv = "\n".join(
        [
            "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000",
            "cve,epss,percentile",
            "CVE-2025-44100,0.00500,0.30000",
            "CVE-2025-44200,0.00500,0.30000",
            "CVE-2025-44300,0.00500,0.30000",
            "CVE-2025-44400,0.00500,0.30000",
        ]
    ) + "\n"
    epss_path = work_dir / "epss.csv"
    epss_path.write_text(epss_csv, encoding="utf-8")

    vc_payload = {
        "data": [
            {
                "cve": ["CVE-2025-44100"],
                "knownRansomwareCampaignUse": "Known",
                "date_added": "2026-11-15",
                "vendorProject": "Acme",
                "product": "Protocol Handler",
                "vulncheck_xdb": [{"xdb_id": "xdb-1"}, {"xdb_id": "xdb-2"}, {"xdb_id": "xdb-3"}],
                "vulncheck_reported_exploitation": [{"url": "https://intel.example/r1"}],
            },
            {
                "cve": ["CVE-2025-44200"],
                "knownRansomwareCampaignUse": "Unknown",
                "date_added": "2026-11-18",
                "vendorProject": "Acme",
                "product": "Edge Gateway",
                "xdb_count": 1,
                "reported_exploitation_count": 1,
            },
        ]
    }
    vc_path = work_dir / "vulncheck_kev.json"
    vc_path.write_text(json.dumps(vc_payload, indent=2), encoding="utf-8")

    euvd_payload = {
        "items": [
            {
                "id": "euvd-2025-44100",
                "aliases": "CVE-2025-44100\nGHSA-4410-abcd-ef01",
                "exploited": True,
                "baseScore": 6.8,
                "datePublished": "2026-11-10",
                "enisaId": "ENISA-2025-44100",
            },
            {
                "id": "EUVD-2025-44200",
                "aliases": ["CVE-2025-44200"],
                "exploited": True,
                "baseScore": 7.5,
                "datePublished": "2026-11-12",
            },
            {
                "id": "EUVD-2025-44300",
                "aliases": "CVE-2025-44300",
                "exploited": True,
                "baseScore": 6.1,
                "datePublished": "2026-11-14",
            },
        ]
    }
    euvd_path = work_dir / "euvd.json"
    euvd_path.write_text(json.dumps(euvd_payload, indent=2), encoding="utf-8")

    return {
        "scan": scan_path,
        "assets": assets_path,
        "kev": kev_path,
        "epss": epss_path,
        "vulncheck": vc_path,
        "euvd": euvd_path,
    }


def _find_by_cve(rows: Sequence[Dict[str, Any]], cve_id: str) -> Dict[str, Any]:
    target = cve_id.strip().upper()
    for row in rows:
        if str(row.get("primary_cve") or "").strip().upper() == target:
            return row
    raise AssertionError(f"Expected finding for {target}, got {[r.get('primary_cve') for r in rows]}")


def _install_network_tripwires(monkeypatch: pytest.MonkeyPatch) -> List[str]:
    """Fail immediately if any test code attempts DNS resolution, socket connect, or HTTP dispatch."""
    calls: List[str] = []

    def _forbid_getaddrinfo(*args: Any, **kwargs: Any) -> Any:
        calls.append(f"getaddrinfo:{args!r}")
        raise AssertionError(f"Unexpected DNS lookup via socket.getaddrinfo: {args!r}")

    def _forbid_create_connection(*args: Any, **kwargs: Any) -> Any:
        calls.append(f"create_connection:{args!r}")
        raise AssertionError(f"Unexpected TCP dial via socket.create_connection: {args!r}")

    def _forbid_socket_connect(self: Any, address: Any) -> Any:
        calls.append(f"socket.connect:{address!r}")
        raise AssertionError(f"Unexpected socket.connect to {address!r}")

    def _forbid_session_send(self: Any, request: Any, **kwargs: Any) -> Any:
        calls.append(f"requests.send:{getattr(request, 'url', '')!r}")
        raise AssertionError(f"Unexpected HTTP request via requests.Session.send: {getattr(request, 'url', '')!r}")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_getaddrinfo)
    monkeypatch.setattr(socket, "create_connection", _forbid_create_connection)
    monkeypatch.setattr(socket.socket, "connect", _forbid_socket_connect)
    monkeypatch.setattr(requests.Session, "send", _forbid_session_send)
    return calls


# ===========================================================================
# Pillar 1: Ergonomics & Contract Compliance (Erg)
# ===========================================================================


def test_p1_erg_vulncheck_snapshot_loaders_json_jsonl_csv_and_target_filtering(tmp_path: Path) -> None:
    """Verify offline JSON, JSONL, and CSV VulnCheck KEV++ snapshot loaders, duplicate merging, and target filtering."""
    pfh = _make_pfh(tmp_path)

    # 1. JSON envelope ("data") with multi-CVE row and duplicate CVE merge
    json_path = tmp_path / "vc_data.json"
    json_path.write_text(
        json.dumps(
            {
                "data": [
                    {
                        "cve": ["cve-2025-1001", "CVE-2025-1002"],
                        "knownRansomwareCampaignUse": "Unknown",
                        "date_added": "2026-05-10",
                        "vendorProject": "Acme",
                        "product": "EdgeBox",
                        "vulncheck_xdb": [{"id": "x1"}],
                        "vulncheck_reported_exploitation": [{"url": "https://ex.invalid/1"}],
                        "sources": ["threat_feed_a"],
                    },
                    {
                        "cveID": "CVE-2025-1001",
                        "knownRansomwareCampaignUse": "Known",
                        "dateAdded": "2026-04-01",
                        "xdb_count": 4,
                        "reported_exploitation_count": 3,
                        "source": "threat_feed_b",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    recs_json = load_vulncheck_kev_snapshot(json_path, pfh=pfh)
    assert set(recs_json.keys()) == {"CVE-2025-1001", "CVE-2025-1002"}
    r1 = recs_json["CVE-2025-1001"]
    assert isinstance(r1, VulnCheckKevRecord)
    assert r1.in_vulncheck_kev is True
    assert r1.vulncheck_ransomware is True
    assert r1.date_added == "2026-04-01"
    assert r1.vendor_project == "Acme"
    assert r1.product == "EdgeBox"
    assert r1.xdb_count == 4
    assert r1.reported_exploitation_count == 3
    assert set(r1.sources) == {"vulncheck_kev", "threat_feed_a", "threat_feed_b"}
    assert r1.to_dict()["cve_id"] == "CVE-2025-1001"
    assert recs_json["CVE-2025-1002"].vulncheck_ransomware is False

    # 2. JSONL / NDJSON format with blank lines
    jsonl_path = tmp_path / "vc_feed.jsonl"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "cve_id": "CVE-2025-2001",
                        "vulncheck_ransomware": True,
                        "date_added": "2026-06-01",
                        "vendor_project": "Contoso",
                        "product": "Gateway",
                        "xdb_count": 2,
                    }
                ),
                "",
                json.dumps(
                    {
                        "cve": ["CVE-2025-2002"],
                        "known_ransomware_campaign_use": "no",
                        "reported_exploitation_count": 5,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    recs_jsonl = load_vulncheck_kev_snapshot(jsonl_path, pfh=pfh)
    assert set(recs_jsonl.keys()) == {"CVE-2025-2001", "CVE-2025-2002"}
    assert recs_jsonl["CVE-2025-2001"].vulncheck_ransomware is True
    assert recs_jsonl["CVE-2025-2001"].xdb_count == 2
    assert recs_jsonl["CVE-2025-2002"].vulncheck_ransomware is False
    assert recs_jsonl["CVE-2025-2002"].reported_exploitation_count == 5

    # 3. CSV format with multi-CVE cell and target_cves filtering
    csv_path = tmp_path / "vc_feed.csv"
    csv_path.write_text(
        "\n".join(
            [
                "cve,knownRansomwareCampaignUse,date_added,vendorProject,product,xdb_count,reported_exploitation_count,sources",
                '"CVE-2025-3001;CVE-2025-3002",Known,2026-07-02,VendorX,ProdY,7,2,"src1,src2"',
                "CVE-2025-3003,Unknown,2026-07-03,VendorZ,ProdW,0,1,src3",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    recs_csv = load_vulncheck_kev_snapshot(csv_path, pfh=pfh)
    assert set(recs_csv.keys()) == {"CVE-2025-3001", "CVE-2025-3002", "CVE-2025-3003"}
    assert recs_csv["CVE-2025-3001"].vulncheck_ransomware is True
    assert recs_csv["CVE-2025-3001"].xdb_count == 7
    assert recs_csv["CVE-2025-3002"].product == "ProdY"
    assert recs_csv["CVE-2025-3003"].vulncheck_ransomware is False

    filtered = load_vulncheck_kev_snapshot(csv_path, pfh=pfh, target_cves={"cve-2025-3002"})
    assert list(filtered.keys()) == ["CVE-2025-3002"]
    assert load_vulncheck_kev_snapshot(csv_path, pfh=pfh, target_cves=set()) == {}

    overlay = ExtendedIntelOverlay(
        cve_id="cve-2025-3001",
        in_vulncheck_kev=True,
        vulncheck_ransomware=True,
        euvd_id="euvd-2025-3001",
        euvd_exploited=True,
        euvd_score=8.5,
        sources=("vulncheck_kev", "enisa_euvd"),
    )
    od = overlay.to_dict()
    assert od["cve_id"] == "CVE-2025-3001"
    assert od["euvd_id"] == "EUVD-2025-3001"
    assert od["euvd_score"] == 8.5


def test_p1_erg_euvd_snapshot_loaders_json_jsonl_csv_and_alias_merging(tmp_path: Path) -> None:
    """Verify offline JSON, JSONL, and CSV ENISA EUVD snapshot loaders, alias normalization, and duplicate merging."""
    pfh = _make_pfh(tmp_path)

    # 1. JSON envelope ("items") with nested cvss dict and duplicate CVE merge
    json_path = tmp_path / "euvd_items.json"
    json_path.write_text(
        json.dumps(
            {
                "items": [
                    {
                        "id": "euvd-2025-5001",
                        "aliases": "cve-2025-5001\nghsa-1111-2222-3333",
                        "exploited": False,
                        "cvss": {"baseScore": 6.4},
                        "datePublished": "2026-08-10",
                        "enisaId": "ENISA-5001",
                    },
                    {
                        "id": "EUVD-2025-5009",
                        "aliases": ["CVE-2025-5001", "GHSA-9999-8888-7777"],
                        "exploited": True,
                        "baseScore": 8.9,
                        "datePublished": "2026-08-01",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    e_json = load_euvd_snapshot(json_path, pfh=pfh)
    assert list(e_json.keys()) == ["CVE-2025-5001"]
    rec = e_json["CVE-2025-5001"]
    assert isinstance(rec, EuvdRecord)
    # Exploited record's EUVD ID takes precedence, max score wins, earliest date wins, aliases unioned
    assert rec.euvd_id == "EUVD-2025-5009"
    assert rec.euvd_exploited is True
    assert rec.euvd_score == 8.9
    assert rec.date_published == "2026-08-01"
    assert rec.enisa_id == "ENISA-5001"
    assert "CVE-2025-5001" in rec.aliases
    assert "GHSA-1111-2222-3333" in rec.aliases
    assert "GHSA-9999-8888-7777" in rec.aliases
    assert rec.to_dict()["euvd_id"] == "EUVD-2025-5009"

    # 2. JSONL / NDJSON format
    jsonl_path = tmp_path / "euvd_feed.ndjson"
    jsonl_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "euvd_id": "euvd-2025-6001",
                        "cve_id": "CVE-2025-6001",
                        "isExploited": True,
                        "base_score": "7.2",
                    }
                ),
                json.dumps(
                    {
                        "enisa_id": "EUVD-2025-6002",
                        "aliases": "CVE-2025-6002",
                        "exploited": False,
                        "cvssScore": 4.3,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    e_jsonl = load_euvd_snapshot(jsonl_path, pfh=pfh)
    assert set(e_jsonl.keys()) == {"CVE-2025-6001", "CVE-2025-6002"}
    assert e_jsonl["CVE-2025-6001"].euvd_id == "EUVD-2025-6001"
    assert e_jsonl["CVE-2025-6001"].euvd_exploited is True
    assert e_jsonl["CVE-2025-6001"].euvd_score == 7.2
    assert e_jsonl["CVE-2025-6002"].euvd_exploited is False
    assert e_jsonl["CVE-2025-6002"].euvd_score == 4.3

    # 3. CSV format + target_cves filtering
    csv_path = tmp_path / "euvd_feed.csv"
    csv_path.write_text(
        "\n".join(
            [
                "id,aliases,exploited,baseScore,datePublished",
                'euvd-2025-7001,"CVE-2025-7001 CVE-2025-7002",true,9.1,2026-09-01',
                "EUVD-2025-7003,CVE-2025-7003,false,5.0,2026-09-02",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    e_csv = load_euvd_snapshot(csv_path, pfh=pfh)
    assert set(e_csv.keys()) == {"CVE-2025-7001", "CVE-2025-7002", "CVE-2025-7003"}
    assert e_csv["CVE-2025-7001"].euvd_exploited is True
    assert e_csv["CVE-2025-7002"].euvd_score == 9.1
    assert e_csv["CVE-2025-7003"].euvd_exploited is False

    e_filt = load_euvd_snapshot(csv_path, pfh=pfh, target_cves={"CVE-2025-7003"})
    assert list(e_filt.keys()) == ["CVE-2025-7003"]
    assert load_euvd_snapshot(csv_path, pfh=pfh, target_cves=set()) == {}


def test_p1_erg_cli_intel_sync_refresh_alias_and_status_display(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `vpp intel sync`, `vpp intel refresh` alias, and `vpp intel status` metadata display."""
    # 1. Missing cache status check (read-only: must not create cache file)
    rc_missing = cli_main(["intel", "status", "--feed", "vulncheck", "--json"])
    assert rc_missing == 0
    missing_payload = json.loads(capsys.readouterr().out)
    assert missing_payload["vulncheck_euvd"]["present"] is False
    assert missing_payload["vulncheck_euvd"]["health"] == "missing"
    assert missing_payload["vulncheck_euvd"]["vulncheck_kev_count"] == 0
    assert missing_payload["vulncheck_euvd"]["euvd_count"] == 0

    vc_json = tmp_path / "vc_sync.json"
    vc_json.write_text(
        json.dumps(
            {
                "data": [
                    {"cve": ["CVE-2025-8001"], "knownRansomwareCampaignUse": "Known"},
                    {"cve": ["CVE-2025-8002"], "knownRansomwareCampaignUse": "Unknown"},
                ]
            }
        ),
        encoding="utf-8",
    )
    euvd_csv = tmp_path / "euvd_sync.csv"
    euvd_csv.write_text(
        "id,aliases,exploited,baseScore\n"
        "EUVD-2025-8001,CVE-2025-8001,true,8.4\n"
        "EUVD-2025-8003,CVE-2025-8003,false,5.5\n",
        encoding="utf-8",
    )

    # 2. `vpp intel sync --vulncheck-kev ... --euvd ...`
    rc_sync = cli_main(["intel", "sync", "--vulncheck-kev", str(vc_json), "--euvd", str(euvd_csv)])
    sync_out = capsys.readouterr().out
    assert rc_sync == 0
    assert "vulncheck_kev" in sync_out
    assert "euvd" in sync_out

    # 3. `vpp intel status --json` and human-readable status display
    rc_status_json = cli_main(["intel", "status", "--json"])
    assert rc_status_json == 0
    status_json = json.loads(capsys.readouterr().out)
    vc_meta = status_json["vulncheck_euvd"]
    assert vc_meta["present"] is True
    assert vc_meta["health"] == "valid"
    assert vc_meta["vulncheck_kev_count"] == 2
    assert vc_meta["euvd_count"] == 2
    assert vc_meta["euvd_exploited_count"] == 1
    assert vc_meta["rows"] == 4
    assert vc_meta["signature_mode"] == "sha256"
    assert vc_meta["vulncheck_source"] == vc_json.name
    assert vc_meta["euvd_source"] == euvd_csv.name
    assert vc_meta["vulncheck_last_updated"] is not None
    assert vc_meta["euvd_last_updated"] is not None
    assert len(str(vc_meta["sha256"])) == 64

    rc_status_text = cli_main(["intel", "status", "--feed", "euvd"])
    status_text = capsys.readouterr().out
    assert rc_status_text == 0
    assert "vulncheck_euvd" in status_text
    assert "integrity=valid" in status_text
    assert "vulncheck_kev=2" in status_text
    assert "euvd=2" in status_text
    assert "euvd_exploited=1" in status_text

    # 4. `vpp intel refresh` alias rewrites to `sync` and updates cache
    parsed_alias = get_args(["intel", "refresh", "--vulncheck-kev", str(vc_json), "--euvd", str(euvd_csv)])
    assert parsed_alias.command == "intel"
    assert parsed_alias.action == "sync"

    vc_jsonl = tmp_path / "vc_refresh.jsonl"
    vc_jsonl.write_text(
        json.dumps({"cve_id": "CVE-2025-8009", "vulncheck_ransomware": True}) + "\n",
        encoding="utf-8",
    )
    euvd_jsonl = tmp_path / "euvd_refresh.jsonl"
    euvd_jsonl.write_text(
        json.dumps({"id": "EUVD-2025-8009", "aliases": "CVE-2025-8009", "exploited": True, "baseScore": 9.0}) + "\n",
        encoding="utf-8",
    )
    rc_refresh = cli_main(["intel", "refresh", "--vulncheck-kev", str(vc_jsonl), "--euvd", str(euvd_jsonl)])
    refresh_out = capsys.readouterr().out
    assert rc_refresh == 0
    assert "vulncheck_kev" in refresh_out
    assert "euvd" in refresh_out

    rc_after = cli_main(["intel", "status", "--feed", "vulncheck", "--json"])
    assert rc_after == 0
    after_meta = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
    assert after_meta["health"] == "valid"
    assert after_meta["vulncheck_kev_count"] == 3
    assert after_meta["euvd_count"] == 3
    assert after_meta["euvd_exploited_count"] == 2


def test_p1_erg_cli_validation_blank_paths_raw_token_and_conflicting_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify clear exit-2 diagnostics on blank snapshot paths, raw credentials in --vulncheck-token-env, and invalid flag combos."""
    fx = _write_overlay_scan_fixture(tmp_path / "fx_val")
    dummy_scan = fx["scan"]
    dummy_snap = tmp_path / "snap.json"
    dummy_snap.write_text("[]", encoding="utf-8")

    # Blank / whitespace paths on `vpp scan`
    for bad_flag, bad_val in (
        ("--vulncheck-kev", ""),
        ("--vulncheck-kev", "   "),
        ("--euvd", ""),
        ("--euvd", "   "),
    ):
        rc = cli_main(["scan", str(dummy_scan), bad_flag, bad_val, "--offline"])
        err = capsys.readouterr().err
        assert rc == 2
        assert bad_flag in err
        assert "empty or whitespace" in err.lower()

    # Blank / whitespace paths on `vpp intel sync`
    for bad_flag, bad_val in (
        ("--vulncheck-kev", ""),
        ("--euvd", "   "),
    ):
        rc = cli_main(["intel", "sync", bad_flag, bad_val])
        err = capsys.readouterr().err
        assert rc == 2
        assert bad_flag in err
        assert "empty or whitespace" in err.lower()

    # Raw token / invalid env var name passed to `--vulncheck-token-env`
    for raw_cred in (
        "vulncheck_live_secret-token=1234",
        "Bearer eyJhbGciOiJIUzI1NiJ9",
        "123_INVALID_START",
        "bad/env/name",
        "",
    ):
        rc = cli_main(["intel", "sync", "--vulncheck-online", "--vulncheck-token-env", raw_cred])
        err = capsys.readouterr().err
        assert rc == 2
        assert "--vulncheck-token-env" in err
        assert "environment variable name" in err.lower()

    # URL passed to local snapshot flags
    for argv in (
        ["intel", "sync", "--vulncheck-kev", "https://api.vulncheck.com/v3/index/vulncheck-kev"],
        ["intel", "sync", "--euvd", "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"],
        ["scan", str(dummy_scan), "--db", str(tmp_path / "url.db"), "--offline", "--no-nvd", "--no-exploit", "--vulncheck-kev", "https://api.vulncheck.com/feed.json"],
        ["scan", str(dummy_scan), "--db", str(tmp_path / "url2.db"), "--offline", "--no-nvd", "--no-exploit", "--euvd", "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"],
    ):
        rc = cli_main(argv)
        err = capsys.readouterr().err
        assert rc == 2
        assert "local snapshot path, not a url" in err.lower()

    # Conflicting / misplaced `vpp intel` flag combinations
    for argv in (
        ["intel", "status", "--vulncheck-kev", str(dummy_snap)],
        ["intel", "status", "--euvd", str(dummy_snap)],
        ["intel", "status", "--vulncheck-online"],
        ["intel", "status", "--euvd-online"],
        ["intel", "sync", "--vulncheck-kev", str(dummy_snap), "--vulncheck-online"],
        ["intel", "sync", "--euvd", str(dummy_snap), "--euvd-online"],
        ["intel", "sync", "--feed", "vulncheck"],
        ["intel", "sync", "--feed", "euvd"],
    ):
        rc = cli_main(argv)
        err = capsys.readouterr().err
        assert rc == 2
        assert err.strip() != ""


# ===========================================================================
# Pillar 2: Operational Edge Cases (Ops)
# ===========================================================================


def test_p2_ops_pre_v22_duckdb_auto_migration_and_ro_compatibility(tmp_path: Path) -> None:
    """Verify pre-v2.2.0 DuckDB workspaces without the 5 extended-intel columns work in RO mode and auto-migrate on RW open."""
    legacy_db = tmp_path / "pre_v22_legacy.vpp.db"

    # Build an authentic pre-v2.2.0 DuckDB schema by omitting the 5 v2.2.0 enrichment_snapshots columns
    legacy_ddl_lines = [
        line
        for line in _load_schema_sql().splitlines()
        if not any(col in line for col in _EXTENDED_INTEL_COLS)
    ]
    legacy_ddl = "\n".join(legacy_ddl_lines)

    raw_conn = duckdb.connect(str(legacy_db))
    try:
        raw_conn.execute(legacy_ddl)
        raw_conn.execute(
            """
            INSERT INTO runs (run_id, created_at_utc, vpp_version, profile, intel_metadata_json)
            VALUES ('legacy-run-1', '2026-01-15T00:00:00Z', '2.1.2', 'bod-26-04', '{}')
            """
        )
        raw_conn.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address,
                internet_facing, declared_criticality, derived_criticality,
                inventory_status, env_tags_json, open_ports_json
            ) VALUES (
                'legacy-run-1', 'asset-1', 'ip:203.0.113.10', 'legacy.acme.test', '203.0.113.10',
                TRUE, 'medium', 'Medium', 'matched', '{}', '[]'
            )
            """
        )
        raw_conn.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, ghsa_ids_json, title, description,
                scanner_severity, scanner_cvss_score, scanner_cvss_vector,
                detection_mode, signal_reliability, ingestion_confidence,
                source_format, references_json, tags_json, exploit_evidence,
                is_deduplicated, source_count
            ) VALUES (
                'legacy-run-1', 'fid-legacy-1', 'asset-1', 'cve_threat', 'CVE-2025-90001',
                '["CVE-2025-90001"]', '["CWE-200"]', '[]', 'Legacy Finding', 'Legacy description.',
                'Medium', 5.3, 'CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L',
                'credentialed_host', 1.0, 0.95, 'nessus_xml', '[]', '[]', FALSE, FALSE, 1
            )
            """
        )
        raw_conn.execute(
            "INSERT INTO finding_cves (run_id, finding_id, cve_id) VALUES ('legacy-run-1', 'fid-legacy-1', 'CVE-2025-90001')"
        )
        raw_conn.execute(
            """
            INSERT INTO enrichment_snapshots (
                run_id, cve_id, cvss_score, cvss_vector, cvss_version, cvss_provenance,
                epss_score, epss_percentile, in_kev, verified_exploit, heuristic_exploit_mention,
                exploit_refs_json, ghsa_ids_json, osv_ids_json, enrichment_confidence,
                sources_json, pre_kev_score, pre_kev_flag, pre_kev_reasons_json
            ) VALUES (
                'legacy-run-1', 'CVE-2025-90001', 5.3, 'CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L', '3.1', 'NVD',
                0.005, 0.30, FALSE, FALSE, FALSE,
                '[]', '[]', '[]', 0.85, '["nvd","epss"]', 0.12, FALSE, '[]'
            )
            """
        )
        raw_conn.execute(
            """
            INSERT INTO scores (
                run_id, finding_id, asset_id, scoring_track,
                raw_risk_score, operational_score, risk_band, score_trace_json
            ) VALUES (
                'legacy-run-1', 'fid-legacy-1', 'asset-1', 'cve_threat',
                6.775, 4.2344, 'Medium', '{"primary_cve":"CVE-2025-90001","in_kev":false}'
            )
            """
        )
        raw_conn.execute(
            """
            INSERT INTO triage_decisions (
                run_id, finding_id, asset_id, profile, priority_tier, oal_compat,
                ssvc_action, sla_bucket, sla_days, decision_status,
                assumed_state_json, rationale_summary
            ) VALUES (
                'legacy-run-1', 'fid-legacy-1', 'asset-1', 'bod-26-04', 'P3', 'OAL-3',
                'Track', 'Fix on Upgrade', NULL, 'active', '{}', 'Legacy rationale'
            )
            """
        )
        raw_conn.execute(
            """
            INSERT INTO aci_signals (
                run_id, finding_id, asset_id, capabilities_json, chains_json,
                matched_tokens_json, confidence, uplift_score
            ) VALUES (
                'legacy-run-1', 'fid-legacy-1', 'asset-1', '[]', '[]', '[]', 0.0, 0.0
            )
            """
        )
        assert _EXTENDED_INTEL_COLS.isdisjoint(_table_columns(raw_conn, "enrichment_snapshots"))
    finally:
        raw_conn.close()

    if os.name == "posix":
        os.chmod(legacy_db, 0o600)

    # Phase A: Read-only compatibility on pre-v2.2.0 DB (must NOT mutate schema or crash)
    with VppDatabase(legacy_db, read_only=True) as ro_db:
        assert _EXTENDED_INTEL_COLS.isdisjoint(_table_columns(ro_db.conn, "enrichment_snapshots"))

        rows, total = query_findings_page(ro_db, "legacy-run-1", limit=10)
        assert total == 1
        assert rows[0]["in_vulncheck_kev"] is False
        assert rows[0]["vulncheck_ransomware"] is False
        assert rows[0]["euvd_id"] is None
        assert rows[0]["euvd_exploited"] is False
        assert rows[0]["euvd_score"] is None

        detail = get_finding_detail(ro_db, "legacy-run-1", "fid-legacy-1")
        assert detail is not None
        assert detail["in_vulncheck_kev"] is False
        assert detail["vulncheck_ransomware"] is False
        assert detail["euvd_id"] is None
        assert detail["euvd_exploited"] is False
        assert detail["euvd_score"] is None

        counts = get_run_summary_counts(ro_db, "legacy-run-1")
        assert counts["vulncheck_kev_findings"] == 0
        assert counts["euvd_exploited_findings"] == 0

        enrich_map = ScoringV3Pass()._build_duckdb_enrich_map(ro_db.conn, "legacy-run-1")
        assert "CVE-2025-90001" in enrich_map
        assert enrich_map["CVE-2025-90001"][15:20] == (False, False, None, False, None)

        md_ro = render_dossier_markdown(ro_db, "legacy-run-1")
        html_ro = render_dossier_html(ro_db, "legacy-run-1")
        assert "CVE-2025-90001" in md_ro
        assert "CVE-2025-90001" in html_ro

    # MCP read-only tools also operate cleanly on unmigrated pre-v2.2.0 DB
    dispatcher = McpToolDispatcher(McpServerConfig(db_path=legacy_db, allow_write=False))
    ov = dispatcher.call_tool("vpp_run_overview", {"run_id": "legacy-run-1"})
    assert ov["isError"] is False
    assert ov["structuredContent"]["vulncheck_kev_findings"] == 0
    assert ov["structuredContent"]["euvd_exploited_findings"] == 0

    ex = dispatcher.call_tool("vpp_explain_finding", {"run_id": "legacy-run-1", "finding_id": "fid-legacy-1"})
    assert ex["isError"] is False
    assert ex["structuredContent"]["finding"]["in_vulncheck_kev"] is False
    assert ex["structuredContent"]["finding"]["euvd_exploited"] is False

    # Phase B: Writable open auto-migrates all 5 columns idempotently and preserves legacy rows
    with VppDatabase(legacy_db, read_only=False) as rw_db:
        cols_after = _table_columns(rw_db.conn, "enrichment_snapshots")
        assert _EXTENDED_INTEL_COLS.issubset(cols_after)

        # Idempotent re-run
        ensure_v21_schema(rw_db)
        assert _EXTENDED_INTEL_COLS.issubset(_table_columns(rw_db.conn, "enrichment_snapshots"))

        legacy_row = rw_db.execute(
            """
            SELECT in_vulncheck_kev, vulncheck_ransomware, euvd_id, euvd_exploited, euvd_score
            FROM enrichment_snapshots
            WHERE run_id = 'legacy-run-1' AND cve_id = 'CVE-2025-90001'
            """
        ).fetchone()
        assert legacy_row is not None
        assert bool(legacy_row[0]) is False
        assert bool(legacy_row[1]) is False
        assert legacy_row[2] is None
        assert bool(legacy_row[3]) is False
        assert legacy_row[4] is None

        # Upsert populated v2.2.0 extended-intel fields and verify round-trip
        upsert_enrichment_snapshots(
            rw_db,
            "legacy-run-1",
            [
                {
                    "cve_id": "CVE-2025-90001",
                    "cvss_score": 5.3,
                    "cvss_provenance": "NVD",
                    "in_kev": False,
                    "in_vulncheck_kev": True,
                    "vulncheck_ransomware": True,
                    "euvd_id": "euvd-2025-90001",
                    "euvd_exploited": True,
                    "euvd_score": 8.7,
                }
            ],
        )
        migrated_detail = get_finding_detail(rw_db, "legacy-run-1", "fid-legacy-1")
        assert migrated_detail is not None
        assert migrated_detail["in_kev"] is False
        assert migrated_detail["in_vulncheck_kev"] is True
        assert migrated_detail["vulncheck_ransomware"] is True
        assert migrated_detail["euvd_id"] == "EUVD-2025-90001"
        assert migrated_detail["euvd_exploited"] is True
        assert migrated_detail["euvd_score"] == pytest.approx(8.7)

        migrated_counts = get_run_summary_counts(rw_db, "legacy-run-1")
        assert migrated_counts["kev_findings"] == 0
        assert migrated_counts["vulncheck_kev_findings"] == 1
        assert migrated_counts["euvd_exploited_findings"] == 1


def test_p2_ops_cache_0600_perms_sha256_and_hmac_signing_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify VulnCheckEuvdCache enforces 0o600 perms, SHA-256 + optional HMAC-SHA256 signing, and replace semantics."""
    cache_dir = tmp_path / "secure_cache"
    cache = VulnCheckEuvdCache(cache_dir=cache_dir)

    assert cache.db_path == cache_dir / DEFAULT_CACHE_FILENAME
    assert cache.sig_path == Path(f"{cache.db_path}.sig.json")
    assert stat.S_IMODE(os.lstat(cache_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(cache.db_path).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(cache.sig_path).st_mode) == 0o600

    # No WAL/SHM/journal sidecars at rest
    for suffix in ("-wal", "-shm", "-journal"):
        assert not os.path.lexists(f"{cache.db_path}{suffix}")

    sig_sha_only = json.loads(cache.sig_path.read_text(encoding="utf-8"))
    assert sig_sha_only["schema_version"] == 1
    assert sig_sha_only["mode"] == "sha256"
    assert "hmac_sha256" not in sig_sha_only
    expected_sha = hashlib.sha256(cache.db_path.read_bytes()).hexdigest()
    assert sig_sha_only["sha256"] == expected_sha

    # Save records and verify upsert + replace=True behavior
    saved_vc = cache.save_vulncheck_records(
        [
            VulnCheckKevRecord(cve_id="CVE-2025-1111", vulncheck_ransomware=True, xdb_count=3),
            VulnCheckKevRecord(cve_id="CVE-2025-1112", vulncheck_ransomware=False),
        ],
        source="snap1.json",
    )
    assert saved_vc == 2
    saved_euvd = cache.save_euvd_records(
        [
            EuvdRecord(cve_id="CVE-2025-1111", euvd_id="EUVD-2025-1111", euvd_exploited=True, euvd_score=7.9),
        ],
        source="euvd1.json",
    )
    assert saved_euvd == 1

    ov = cache.lookup_cve("cve-2025-1111")
    assert ov is not None
    assert ov.in_vulncheck_kev is True
    assert ov.vulncheck_ransomware is True
    assert ov.euvd_id == "EUVD-2025-1111"
    assert ov.euvd_exploited is True
    assert ov.euvd_score == pytest.approx(7.9)
    assert set(ov.sources) == {"vulncheck_kev", "enisa_euvd"}
    assert cache.lookup_cve("CVE-2025-9999") is None
    assert cache.lookup_cve("INVALID") is None

    # Replace mode removes previous records cleanly
    cache.save_vulncheck_records(
        [VulnCheckKevRecord(cve_id="CVE-2025-1113", vulncheck_ransomware=False)],
        replace=True,
        source="snap2.json",
    )
    assert cache.lookup_cve("CVE-2025-1112") is None
    assert cache.lookup_cve("CVE-2025-1113") is not None
    assert cache.metadata()["vulncheck_kev_count"] == 1

    # HMAC-SHA256 signing lifecycle with VP_SQLITE_HMAC_KEY
    hmac_dir = tmp_path / "hmac_cache"
    hmac_key = "test-vpp-hmac-key-2026"
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", hmac_key)

    hmac_cache = VulnCheckEuvdCache(cache_dir=hmac_dir)
    hmac_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-2222")], source="hmac.json")

    assert stat.S_IMODE(os.lstat(hmac_cache.db_path).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(hmac_cache.sig_path).st_mode) == 0o600
    hmac_sig = json.loads(hmac_cache.sig_path.read_text(encoding="utf-8"))
    db_sha = hashlib.sha256(hmac_cache.db_path.read_bytes()).hexdigest()
    expected_mac = hmac.new(hmac_key.encode("utf-8"), db_sha.encode("utf-8"), hashlib.sha256).hexdigest()
    assert hmac_sig["mode"] == "hmac-sha256"
    assert hmac_sig["sha256"] == db_sha
    assert hmac_sig["hmac_sha256"] == expected_mac

    # Re-open with same key verifies cleanly
    reopened = VulnCheckEuvdCache(cache_dir=hmac_dir, create_if_missing=False)
    meta = reopened.metadata()
    assert meta["signature_mode"] == "hmac-sha256"
    assert meta["hmac_enabled"] is True
    assert meta["vulncheck_kev_count"] == 1
    assert reopened.lookup_cve("CVE-2025-2222") is not None


def test_p2_ops_cache_lookup_many_chunking_over_900_cves(tmp_path: Path) -> None:
    """Verify lookup_many chunks SQLite IN clauses cleanly past the 900-parameter boundary."""
    cache = VulnCheckEuvdCache(cache_dir=tmp_path / "chunk_cache")

    vc_records = [
        VulnCheckKevRecord(
            cve_id=f"CVE-2025-{10000 + i}",
            vulncheck_ransomware=(i % 10 == 0),
        )
        for i in range(1250)
    ]
    euvd_records = [
        EuvdRecord(
            cve_id=f"CVE-2025-{10200 + i}",
            euvd_id=f"EUVD-2025-{10200 + i}",
            euvd_exploited=(i % 2 == 0),
            euvd_score=round(5.0 + (i % 50) * 0.1, 1),
        )
        for i in range(1050)
    ]

    assert cache.save_vulncheck_records(vc_records, source="bulk_vc.json") == 1250
    assert cache.save_euvd_records(euvd_records, source="bulk_euvd.json") == 1050

    query_cves = [f"cve-2025-{10000 + i}" for i in range(1350)]
    query_cves.extend(["CVE-2025-10000", "NOT-A-CVE", "", "CVE-2025-99999"])
    results = cache.lookup_many(query_cves)

    # CVEs 10000..11249 are in both/either (1250 total unique matching CVEs)
    assert len(results) == 1250
    # VulnCheck-only (10000..10199)
    assert results["CVE-2025-10000"].in_vulncheck_kev is True
    assert results["CVE-2025-10000"].vulncheck_ransomware is True
    assert results["CVE-2025-10000"].euvd_id is None
    assert results["CVE-2025-10000"].sources == ("vulncheck_kev",)
    # Overlap across chunk boundary (e.g. 10950)
    assert results["CVE-2025-10950"].in_vulncheck_kev is True
    assert results["CVE-2025-10950"].euvd_id == "EUVD-2025-10950"
    assert results["CVE-2025-10950"].euvd_exploited is True
    assert set(results["CVE-2025-10950"].sources) == {"vulncheck_kev", "enisa_euvd"}
    # Missing CVE not included
    assert "CVE-2025-99999" not in results
    assert cache.lookup_many([]) == {}
    assert cache.lookup_many(["NOT-A-CVE"]) == {}


def test_p2_ops_empty_snapshots_and_csv_field_size_limit_restoration(tmp_path: Path) -> None:
    """Verify empty snapshot handling and strict csv.field_size_limit restoration on both success and failure."""
    pfh = _make_pfh(tmp_path)

    # Empty / whitespace / empty-envelope / header-only snapshots return {}
    empty_cases = [
        ("empty.json", ""),
        ("ws.jsonl", "   \n\t\n"),
        ("empty_list.json", "[]"),
        ("empty_vc_env.json", '{"data": []}'),
        ("header_only_vc.csv", "cve,knownRansomwareCampaignUse,vendorProject\n"),
        ("no_valid_cve_vc.json", '{"data": [{"cve": ["NOT-A-CVE"]}]}'),
    ]
    for fname, body in empty_cases:
        p = tmp_path / fname
        p.write_text(body, encoding="utf-8")
        assert load_vulncheck_kev_snapshot(p, pfh=pfh) == {}

    euvd_empty_cases = [
        ("euvd_empty.json", ""),
        ("euvd_list.json", "[]"),
        ("euvd_env.json", '{"items": []}'),
        ("euvd_header.csv", "id,aliases,exploited,baseScore\n"),
        ("euvd_no_cve.json", '{"items": [{"id": "EUVD-2025-1", "aliases": "GHSA-aaaa-bbbb-cccc"}]}'),
    ]
    for fname, body in euvd_empty_cases:
        p = tmp_path / fname
        p.write_text(body, encoding="utf-8")
        assert load_euvd_snapshot(p, pfh=pfh) == {}

    # csv.field_size_limit restoration on success AND on error
    valid_csv = tmp_path / "restore_ok.csv"
    valid_csv.write_text("cve,knownRansomwareCampaignUse\nCVE-2025-4001,Known\n", encoding="utf-8")

    oversized_csv = tmp_path / "restore_oversized.csv"
    oversized_csv.write_text(
        "cve,product\nCVE-2025-4002," + ("A" * (1024 * 1024 + 64)) + "\n",
        encoding="utf-8",
    )

    orig_limit = csv.field_size_limit()
    custom_limit = 234567
    try:
        csv.field_size_limit(custom_limit)
        assert csv.field_size_limit() == custom_limit

        loaded = load_vulncheck_kev_snapshot(valid_csv, pfh=pfh)
        assert "CVE-2025-4001" in loaded
        assert csv.field_size_limit() == custom_limit

        with pytest.raises(ValueError, match="Malformed CSV"):
            load_vulncheck_kev_snapshot(oversized_csv, pfh=pfh)
        assert csv.field_size_limit() == custom_limit
    finally:
        csv.field_size_limit(orig_limit)


def test_p2_ops_compute_extended_intel_bonus_no_double_counting_matrix() -> None:
    """Exhaustively verify compute_extended_intel_bonus statutory boundary, cap, and no-double-counting matrix."""
    assert VULNCHECK_KEV_BONUS == pytest.approx(1.5)
    assert EUVD_EXPLOITED_BONUS == pytest.approx(1.0)
    assert MAX_EXTENDED_INTEL_BONUS == pytest.approx(1.5)

    # 1. Neither extended-intel signal present -> always (0.0, [])
    for cisa in (False, True):
        for prof in ("default", "bod-26-04"):
            assert compute_extended_intel_bonus(
                in_cisa_kev=cisa,
                in_vulncheck_kev=False,
                euvd_exploited=False,
                profile=prof,
            ) == (0.0, [])

    # 2. in_cisa_kev=True under default profile -> NEVER double-counts (0.0)
    for vc, euvd in ((True, True), (True, False), (False, True)):
        bonus, reasons = compute_extended_intel_bonus(
            in_cisa_kev=True,
            in_vulncheck_kev=vc,
            euvd_exploited=euvd,
            profile="default",
        )
        assert bonus == 0.0
        assert reasons == ["extended_intel_corroborates_cisa_kev"]

    # 3. default profile, in_cisa_kev=False -> bounded operational uplift
    assert compute_extended_intel_bonus(
        in_cisa_kev=False,
        in_vulncheck_kev=True,
        euvd_exploited=False,
        profile="default",
    ) == (1.5, ["vulncheck_kev_verified_exploitation"])

    assert compute_extended_intel_bonus(
        in_cisa_kev=False,
        in_vulncheck_kev=False,
        euvd_exploited=True,
        profile="default",
    ) == (1.0, ["enisa_euvd_exploited"])

    # Both VulnCheck KEV++ AND ENISA EUVD exploited -> strictly capped at +1.5 (NOT +2.5!)
    both_bonus, both_reasons = compute_extended_intel_bonus(
        in_cisa_kev=False,
        in_vulncheck_kev=True,
        euvd_exploited=True,
        profile="default",
    )
    assert both_bonus == pytest.approx(1.5)
    assert both_bonus != pytest.approx(2.5)
    assert both_reasons == [
        "vulncheck_kev_verified_exploitation",
        "enisa_euvd_exploited",
        "extended_intel_bonus_capped",
    ]

    # Profile aliases for default
    for alias in ("legacy_oal", "oal"):
        b_alias, _ = compute_extended_intel_bonus(
            in_cisa_kev=False,
            in_vulncheck_kev=True,
            euvd_exploited=True,
            profile=alias,
        )
        assert b_alias == pytest.approx(1.5)

    # 4. bod-26-04 profile (and aliases) -> strictly advisory-only (0.0) for ALL non-empty combinations
    for bod_alias in ("bod-26-04", "bod_26_04", "ssvc"):
        for cisa in (False, True):
            for vc, euvd in ((True, True), (True, False), (False, True)):
                bonus, reasons = compute_extended_intel_bonus(
                    in_cisa_kev=cisa,
                    in_vulncheck_kev=vc,
                    euvd_exploited=euvd,
                    profile=bod_alias,
                )
                assert bonus == 0.0
                assert reasons == ["extended_intel_advisory_only_under_bod_26_04"]

    # 5. Unknown / invalid profile fails closed
    with pytest.raises(ValueError, match="Unsupported triage profile"):
        compute_extended_intel_bonus(
            in_cisa_kev=False,
            in_vulncheck_kev=True,
            euvd_exploited=False,
            profile="custom-unknown",
        )


def test_p2_ops_online_refresh_redacts_query_and_sets_euvd_exploited_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify online refresh helpers send env Bearer auth, redact URL query params, and infer EUVD exploited endpoint semantics."""
    cache = VulnCheckEuvdCache(cache_dir=tmp_path / "online_ok_cache")
    monkeypatch.setenv("TEST_VC_TOKEN", "vc_super_secret_val")

    captured_calls: List[Tuple[str, Dict[str, str], bool, bool, bool]] = []

    monkeypatch.setattr(
        vc_euvd_mod,
        "_resolve_and_validate_public_ip",
        lambda host, port, *, label: "93.184.216.34",
    )

    def _fake_send(self: requests.Session, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        captured_calls.append(
            (
                str(request.url),
                dict(request.headers),
                bool(self.trust_env),
                "http://" in self.adapters,
                bool(kwargs.get("verify", False)),
            )
        )
        url_s = str(request.url)
        if "vulncheck" in url_s:
            body = json.dumps(
                {"data": [{"cve": ["CVE-2025-51001"], "knownRansomwareCampaignUse": "Known"}]}
            ).encode("utf-8")
        else:
            # Intentionally omit explicit "exploited" key to verify endpoint path default
            body = json.dumps(
                {"items": [{"id": "EUVD-2025-51001", "aliases": "CVE-2025-51001", "baseScore": 8.1}]}
            ).encode("utf-8")
        return _make_synthetic_response(200, body=body, headers={"Content-Length": str(len(body))}, url=url_s)

    monkeypatch.setattr(requests.Session, "send", _fake_send)

    vc_res = refresh_vulncheck_kev_online(
        cache=cache,
        api_token_env="TEST_VC_TOKEN",
        endpoint_url="https://api.vulncheck.com/v3/index/vulncheck-kev?token=should_redact",
        offline=False,
    )
    assert vc_res["records_saved"] == 1
    assert "should_redact" not in vc_res["endpoint"]
    assert vc_res["endpoint"] == "https://api.vulncheck.com/v3/index/vulncheck-kev"

    euvd_res = refresh_euvd_online(
        cache=cache,
        endpoint_url="https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities?page=1",
        offline=False,
    )
    assert euvd_res["records_saved"] == 1
    assert "page=1" not in euvd_res["endpoint"]

    assert len(captured_calls) == 2
    vc_url, vc_hdrs, vc_trust_env, vc_has_http, vc_verify = captured_calls[0]
    assert vc_hdrs.get("Authorization") == "Bearer vc_super_secret_val"
    assert vc_trust_env is False
    assert vc_has_http is False
    assert vc_verify is True
    assert "vulncheck" in vc_url

    _, euvd_hdrs, euvd_trust_env, euvd_has_http, euvd_verify = captured_calls[1]
    assert "Authorization" not in euvd_hdrs
    assert euvd_trust_env is False
    assert euvd_has_http is False
    assert euvd_verify is True

    ov = cache.lookup_cve("CVE-2025-51001")
    assert ov is not None
    assert ov.in_vulncheck_kev is True
    assert ov.vulncheck_ransomware is True
    assert ov.euvd_id == "EUVD-2025-51001"
    assert ov.euvd_exploited is True
    assert ov.euvd_score == pytest.approx(8.1)

    meta = cache.metadata()
    assert "should_redact" not in str(meta.get("vulncheck_source") or "")
    assert "vc_super_secret_val" not in json.dumps(meta)

    # Non-exploited EUVD endpoint path keeps default_exploited=False when field omitted
    euvd_non_exp = refresh_euvd_online(
        cache=cache,
        endpoint_url="https://euvdservices.enisa.europa.eu/api/vulnerabilities",
        offline=False,
    )
    assert euvd_non_exp["records_saved"] == 1
    ov_after = cache.lookup_cve("CVE-2025-51001")
    assert ov_after is not None
    assert ov_after.euvd_exploited is False


# ===========================================================================
# Pillar 3: Cross-Component Boundaries (Bnd)
# ===========================================================================


def test_p3_bnd_bod_26_04_statutory_boundary_scan_duckdb_dossier_mcp(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    STATUTORY BOUNDARY PROOF under `--profile bod-26-04`:
    A non-CISA CVE present in BOTH VulnCheck KEV++ (Ransomware) AND ENISA EUVD exploited on an
    internet-facing asset MUST NOT trigger CISA KEV `in_kev=True` or statutory 3-day/14-day BOD 26-04
    KEV escalation, while still persisting all 5 columns in DuckDB and surfacing in Dossier + MCP.
    """
    fx = _write_overlay_scan_fixture(tmp_path / "fx")
    db_path = tmp_path / "bod_boundary.vpp.db"
    dos_base = tmp_path / "reports" / "bod_dossier"

    # 1. Baseline BOD 26-04 run WITHOUT VulnCheck/EUVD overlays
    rc_base = cli_main(
        [
            "scan",
            str(fx["scan"]),
            "--db",
            str(db_path),
            "--assets",
            str(fx["assets"]),
            "--profile",
            "bod-26-04",
            "--offline",
            "--no-nvd",
            "--no-exploit",
            "--kev-feed",
            str(fx["kev"]),
            "--epss-feed",
            str(fx["epss"]),
            "--run-id",
            "run-bod-baseline",
        ]
    )
    assert rc_base == 0
    capsys.readouterr()

    # 2. Overlay BOD 26-04 run WITH `--vulncheck-kev` and `--euvd` + `--output-dossier`
    rc_overlay = cli_main(
        [
            "scan",
            str(fx["scan"]),
            "--db",
            str(db_path),
            "--assets",
            str(fx["assets"]),
            "--profile",
            "bod-26-04",
            "--offline",
            "--no-nvd",
            "--no-exploit",
            "--kev-feed",
            str(fx["kev"]),
            "--epss-feed",
            str(fx["epss"]),
            "--vulncheck-kev",
            str(fx["vulncheck"]),
            "--euvd",
            str(fx["euvd"]),
            "--run-id",
            "run-bod-overlay",
            "--output-dossier",
            str(dos_base),
        ]
    )
    scan_stdout = capsys.readouterr().out
    assert rc_overlay == 0
    assert "Extended Intel: VulnCheck KEV++=2 | ENISA EUVD Exploited=3" in scan_stdout
    assert "CISA KEV remains sole statutory BOD 26-04 trigger" in scan_stdout

    with VppDatabase(db_path, read_only=True) as db:
        base_rows, _ = query_findings_page(db, "run-bod-baseline", limit=50)
        ov_rows, _ = query_findings_page(db, "run-bod-overlay", limit=50)
        summary = get_run_summary_counts(db, "run-bod-overlay")

        # Statutory KEV count MUST stay strictly 1 (CVE-2025-44200 only!)
        assert summary["kev_findings"] == 1
        assert summary["vulncheck_kev_findings"] == 2
        assert summary["euvd_exploited_findings"] == 3

        base_non_cisa = _find_by_cve(base_rows, "CVE-2025-44100")
        ov_non_cisa = _find_by_cve(ov_rows, "CVE-2025-44100")
        ov_cisa_ctrl = _find_by_cve(ov_rows, "CVE-2025-44200")

        non_cisa_fid = str(ov_non_cisa["finding_id"])
        cisa_ctrl_fid = str(ov_cisa_ctrl["finding_id"])

        detail_non_cisa = get_finding_detail(db, "run-bod-overlay", non_cisa_fid)
        detail_base_non_cisa = get_finding_detail(db, "run-bod-baseline", str(base_non_cisa["finding_id"]))
        detail_cisa_ctrl = get_finding_detail(db, "run-bod-overlay", cisa_ctrl_fid)
        assert detail_non_cisa is not None
        assert detail_base_non_cisa is not None
        assert detail_cisa_ctrl is not None

        # STATUTORY BOUNDARY ASSERTIONS on CVE-2025-44100 (non-CISA, VulnCheck KEV++ + EUVD exploited):
        assert detail_non_cisa["in_kev"] is False
        assert detail_non_cisa["in_vulncheck_kev"] is True
        assert detail_non_cisa["vulncheck_ransomware"] is True
        assert detail_non_cisa["euvd_id"] == "EUVD-2025-44100"
        assert detail_non_cisa["euvd_exploited"] is True
        assert detail_non_cisa["euvd_score"] == pytest.approx(6.8)

        # Must NOT trigger P1 or 3-day/14-day BOD 26-04 KEV escalation
        assert detail_non_cisa["priority_tier"] == "P3"
        assert detail_non_cisa["priority_tier"] != "P1"
        assert detail_non_cisa["sla_days"] is None
        assert detail_non_cisa["sla_bucket"] == "Fix on Upgrade"
        assert detail_non_cisa["ssvc_action"] == "Track"
        assert detail_non_cisa["assumed_state"]["ssvc_inputs"]["exploitation"] == "none"

        # Score and triage decision MUST be 100% identical to baseline BOD 26-04 run
        assert detail_non_cisa["raw_risk_score"] == pytest.approx(detail_base_non_cisa["raw_risk_score"])
        assert detail_non_cisa["operational_score"] == pytest.approx(detail_base_non_cisa["operational_score"])
        assert detail_non_cisa["priority_tier"] == detail_base_non_cisa["priority_tier"]
        assert detail_non_cisa["sla_days"] == detail_base_non_cisa["sla_days"]
        assert detail_non_cisa["score_trace"]["in_kev"] is False
        assert detail_non_cisa["score_trace"]["extended_intel_bonus"] == 0.0
        assert detail_non_cisa["score_trace"]["extended_intel_reasons"] == [
            "extended_intel_advisory_only_under_bod_26_04"
        ]
        assert "vulncheck_kev_corroborated" in detail_non_cisa["pre_kev_reasons"]
        assert "euvd_exploited_corroborated" in detail_non_cisa["pre_kev_reasons"]

        # Positive control: CVE-2025-44200 (in CISA KEV on same host) DOES get statutory 3-day P1
        assert detail_cisa_ctrl["in_kev"] is True
        assert detail_cisa_ctrl["in_vulncheck_kev"] is True
        assert detail_cisa_ctrl["euvd_exploited"] is True
        assert detail_cisa_ctrl["priority_tier"] == "P1"
        assert detail_cisa_ctrl["ssvc_action"] == "Act"
        assert detail_cisa_ctrl["sla_days"] == 3
        assert detail_cisa_ctrl["sla_bucket"] == "3-day + Forensic Triage"
        assert detail_cisa_ctrl["score_trace"]["extended_intel_bonus"] == 0.0

        # Direct DuckDB persistence check on enrichment_snapshots
        snap_row = db.execute(
            """
            SELECT in_kev, in_vulncheck_kev, vulncheck_ransomware, euvd_id, euvd_exploited, euvd_score
            FROM enrichment_snapshots
            WHERE run_id = 'run-bod-overlay' AND cve_id = 'CVE-2025-44100'
            """
        ).fetchone()
        assert snap_row is not None
        assert snap_row[:5] == (False, True, True, "EUVD-2025-44100", True)
        assert snap_row[5] == pytest.approx(6.8)

    # 3. Decision Defense Dossier (.md and .html) surfaces extended intel + statutory boundary
    md_path = dos_base.with_suffix(".md")
    html_path = dos_base.with_suffix(".html")
    assert md_path.exists() and html_path.exists()
    md_text = md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")

    assert "## Extended Threat Intelligence (VulnCheck KEV++ & ENISA EUVD)" in md_text
    assert "CISA KEV remains the sole statutory `BOD 26-04` compliance trigger." in md_text
    assert "**VulnCheck KEV++ Matched Findings:** 2" in md_text
    assert "**ENISA EUVD Exploited Findings:** 3" in md_text
    assert "EUVD-2025-44100" in md_text
    assert "Yes (Ransomware)" in md_text
    assert "P3 / Fix on Upgrade" in md_text

    assert "Extended Threat Intelligence (VulnCheck KEV++ &amp; ENISA EUVD)" in html_text
    assert "CISA KEV remains the sole statutory <code>BOD 26-04</code> trigger." in html_text
    assert "EUVD-2025-44100" in html_text
    assert "VulnCheck KEV++ (Ransomware)" in html_text
    assert "ENISA EUVD Exploited" in html_text

    # 4. MCP `vpp_run_overview`, `vpp_query_findings`, and `vpp_explain_finding` surface extended intel accurately
    dispatcher = McpToolDispatcher(McpServerConfig(db_path=db_path, allow_write=False))
    ov_res = dispatcher.call_tool("vpp_run_overview", {"run_id": "run-bod-overlay"})
    assert ov_res["isError"] is False
    ov_sc = ov_res["structuredContent"]
    assert ov_sc["vulncheck_kev_findings"] == 2
    assert ov_sc["euvd_exploited_findings"] == 3
    assert ov_sc["summary"]["kev_findings"] == 1
    assert "VulnCheckKEV=2, EUVDExploited=3" in ov_res["content"][0]["text"]

    qf_res = dispatcher.call_tool("vpp_query_findings", {"run_id": "run-bod-overlay", "limit": 20})
    assert qf_res["isError"] is False
    mcp_non_cisa = _find_by_cve(qf_res["structuredContent"]["findings"], "CVE-2025-44100")
    assert mcp_non_cisa["in_kev"] is False
    assert mcp_non_cisa["in_vulncheck_kev"] is True
    assert mcp_non_cisa["vulncheck_ransomware"] is True
    assert mcp_non_cisa["euvd_id"] == "EUVD-2025-44100"
    assert mcp_non_cisa["euvd_exploited"] is True
    assert mcp_non_cisa["euvd_score"] == pytest.approx(6.8)

    ex_res = dispatcher.call_tool(
        "vpp_explain_finding",
        {"run_id": "run-bod-overlay", "finding_id": non_cisa_fid},
    )
    assert ex_res["isError"] is False
    ex_sc = ex_res["structuredContent"]
    assert ex_sc["finding"]["in_kev"] is False
    assert ex_sc["finding"]["in_vulncheck_kev"] is True
    assert ex_sc["finding"]["vulncheck_ransomware"] is True
    assert ex_sc["finding"]["euvd_id"] == "EUVD-2025-44100"
    assert ex_sc["finding"]["euvd_exploited"] is True
    assert ex_sc["finding"]["euvd_score"] == pytest.approx(6.8)
    assert ex_sc["score_trace"]["extended_intel_bonus"] == 0.0
    assert ex_sc["ssvc"]["priority_tier"] == "P3"
    assert ex_sc["ssvc"]["sla_days"] is None
    assert "vulncheck_kev_corroborated" in ex_sc["pre_kev"]["reasons"]
    assert "euvd_exploited_corroborated" in ex_sc["pre_kev"]["reasons"]


def test_p3_bnd_default_profile_bounded_uplift_pre_kev_reasons_and_no_double_counting(
    tmp_path: Path,
) -> None:
    """
    Under `--profile default`:
    - Non-CISA CVE in both VulnCheck KEV++ & ENISA EUVD exploited receives bounded +1.5 raw uplift
      (capped, NOT +2.5) recorded in score_trace_json + Pre-KEV corroboration reasons.
    - Non-CISA CVE in ENISA EUVD exploited only receives +1.0 raw uplift.
    - CISA KEV CVE corroborated by VulnCheck KEV++ & EUVD receives +0.0 bonus (no double counting).
    """
    fx = _write_overlay_scan_fixture(tmp_path / "fx")
    db_path = tmp_path / "default_uplift.vpp.db"

    rc_base = cli_main(
        [
            "scan",
            str(fx["scan"]),
            "--db",
            str(db_path),
            "--assets",
            str(fx["assets"]),
            "--profile",
            "default",
            "--offline",
            "--no-nvd",
            "--no-exploit",
            "--kev-feed",
            str(fx["kev"]),
            "--epss-feed",
            str(fx["epss"]),
            "--run-id",
            "run-def-baseline",
        ]
    )
    assert rc_base == 0

    rc_ov = cli_main(
        [
            "scan",
            str(fx["scan"]),
            "--db",
            str(db_path),
            "--assets",
            str(fx["assets"]),
            "--profile",
            "default",
            "--offline",
            "--no-nvd",
            "--no-exploit",
            "--kev-feed",
            str(fx["kev"]),
            "--epss-feed",
            str(fx["epss"]),
            "--vulncheck-kev",
            str(fx["vulncheck"]),
            "--euvd",
            str(fx["euvd"]),
            "--run-id",
            "run-def-overlay",
        ]
    )
    assert rc_ov == 0

    with VppDatabase(db_path, read_only=True) as db:
        base_rows, _ = query_findings_page(db, "run-def-baseline", limit=50)
        ov_rows, _ = query_findings_page(db, "run-def-overlay", limit=50)

        def _detail_pair(cve: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            b_row = _find_by_cve(base_rows, cve)
            o_row = _find_by_cve(ov_rows, cve)
            b_det = get_finding_detail(db, "run-def-baseline", str(b_row["finding_id"]))
            o_det = get_finding_detail(db, "run-def-overlay", str(o_row["finding_id"]))
            assert b_det is not None and o_det is not None
            return b_det, o_det

        # 1. CVE-2025-44100: non-CISA, both VulnCheck KEV++ & EUVD exploited -> capped at +1.5 raw
        b_both, o_both = _detail_pair("CVE-2025-44100")
        assert o_both["in_kev"] is False
        assert round(o_both["raw_risk_score"] - b_both["raw_risk_score"], 4) == pytest.approx(1.5)
        assert round(o_both["operational_score"] - b_both["operational_score"], 4) == pytest.approx(0.9375)
        assert o_both["score_trace"]["extended_intel_bonus"] == pytest.approx(1.5)
        assert o_both["score_trace"]["breakdown"]["extended_intel_bonus"] == pytest.approx(1.5)
        assert o_both["score_trace"]["extended_intel_reasons"] == [
            "vulncheck_kev_verified_exploitation",
            "enisa_euvd_exploited",
            "extended_intel_bonus_capped",
        ]
        assert "vulncheck_kev_corroborated" in o_both["pre_kev_reasons"]
        assert "euvd_exploited_corroborated" in o_both["pre_kev_reasons"]

        # 2. CVE-2025-44300: non-CISA, EUVD exploited ONLY -> +1.0 raw
        b_euvd, o_euvd = _detail_pair("CVE-2025-44300")
        assert o_euvd["in_kev"] is False
        assert round(o_euvd["raw_risk_score"] - b_euvd["raw_risk_score"], 4) == pytest.approx(1.0)
        assert o_euvd["score_trace"]["extended_intel_bonus"] == pytest.approx(1.0)
        assert o_euvd["score_trace"]["extended_intel_reasons"] == ["enisa_euvd_exploited"]
        assert "euvd_exploited_corroborated" in o_euvd["pre_kev_reasons"]
        assert "vulncheck_kev_corroborated" not in o_euvd["pre_kev_reasons"]

        # 3. CVE-2025-44200: CISA KEV + VulnCheck KEV++ + EUVD -> 0.0 bonus (NO double counting!)
        b_cisa, o_cisa = _detail_pair("CVE-2025-44200")
        assert o_cisa["in_kev"] is True
        assert o_cisa["in_vulncheck_kev"] is True
        assert o_cisa["euvd_exploited"] is True
        assert round(o_cisa["raw_risk_score"] - b_cisa["raw_risk_score"], 4) == 0.0
        assert round(o_cisa["operational_score"] - b_cisa["operational_score"], 4) == 0.0
        assert o_cisa["score_trace"]["extended_intel_bonus"] == 0.0
        assert o_cisa["score_trace"]["extended_intel_reasons"] == ["extended_intel_corroborates_cisa_kev"]
        assert "vulncheck_kev_corroborated" not in o_cisa["pre_kev_reasons"]
        assert "euvd_exploited_corroborated" not in o_cisa["pre_kev_reasons"]

        # 4. CVE-2025-44400: baseline control -> 0.0 delta
        b_ctrl, o_ctrl = _detail_pair("CVE-2025-44400")
        assert round(o_ctrl["raw_risk_score"] - b_ctrl["raw_risk_score"], 4) == 0.0
        assert o_ctrl["score_trace"]["extended_intel_bonus"] == 0.0
        assert o_ctrl["score_trace"]["extended_intel_reasons"] == []


def test_p3_bnd_scan_auto_discovers_synced_signed_cache_under_both_profiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify `vpp scan` without --vulncheck-kev/--euvd auto-discovers signed VulnCheckEuvdCache in cache_dir."""
    fx = _write_overlay_scan_fixture(tmp_path / "fx")
    db_path = tmp_path / "autodiscover.vpp.db"
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "autodiscover-hmac-key-2026")

    # Step 1: Sync snapshots into default cache_dir using `vpp intel sync`
    rc_sync = cli_main(
        [
            "intel",
            "sync",
            "--vulncheck-kev",
            str(fx["vulncheck"]),
            "--euvd",
            str(fx["euvd"]),
        ]
    )
    assert rc_sync == 0
    cache_dir = AppPaths.resolve().cache_dir
    expected_cache_sha = VulnCheckEuvdCache(cache_dir=cache_dir, create_if_missing=False).metadata()["sha256"]

    # Step 2: Run `vpp scan` WITHOUT `--vulncheck-kev` / `--euvd` under BOTH default and bod-26-04
    for run_id, profile in (
        ("run-auto-default", "default"),
        ("run-auto-bod", "bod-26-04"),
    ):
        rc = cli_main(
            [
                "scan",
                str(fx["scan"]),
                "--db",
                str(db_path),
                "--assets",
                str(fx["assets"]),
                "--profile",
                profile,
                "--offline",
                "--no-nvd",
                "--no-exploit",
                "--kev-feed",
                str(fx["kev"]),
                "--epss-feed",
                str(fx["epss"]),
                "--run-id",
                run_id,
            ]
        )
        assert rc == 0

    with VppDatabase(db_path, read_only=True) as db:
        # Verify intel_metadata_json records auto-discovered cache SHA-256 and hit counts
        for run_id in ("run-auto-default", "run-auto-bod"):
            raw_meta = db.execute(
                "SELECT intel_metadata_json FROM runs WHERE run_id = ?",
                [run_id],
            ).fetchone()
            assert raw_meta is not None and raw_meta[0]
            meta_obj = json.loads(str(raw_meta[0]))
            assert meta_obj["vulncheck_kev_enabled"] is True
            assert meta_obj["euvd_enabled"] is True
            assert meta_obj["vulncheck_kev_hits"] == 2
            assert meta_obj["euvd_hits"] == 3
            assert meta_obj["euvd_exploited_hits"] == 3
            assert meta_obj["vulncheck_euvd_cache_sha256"] == expected_cache_sha

        def_rows, _ = query_findings_page(db, "run-auto-default", limit=50)
        bod_rows, _ = query_findings_page(db, "run-auto-bod", limit=50)

        def_44100 = get_finding_detail(db, "run-auto-default", str(_find_by_cve(def_rows, "CVE-2025-44100")["finding_id"]))
        bod_44100 = get_finding_detail(db, "run-auto-bod", str(_find_by_cve(bod_rows, "CVE-2025-44100")["finding_id"]))
        assert def_44100 is not None and bod_44100 is not None

        assert def_44100["in_vulncheck_kev"] is True
        assert def_44100["euvd_id"] == "EUVD-2025-44100"
        assert def_44100["euvd_exploited"] is True
        assert def_44100["score_trace"]["extended_intel_bonus"] == pytest.approx(1.5)

        assert bod_44100["in_kev"] is False
        assert bod_44100["in_vulncheck_kev"] is True
        assert bod_44100["euvd_id"] == "EUVD-2025-44100"
        assert bod_44100["euvd_exploited"] is True
        assert bod_44100["score_trace"]["extended_intel_bonus"] == 0.0
        assert bod_44100["priority_tier"] == "P3"
        assert bod_44100["sla_days"] is None
        assert round(def_44100["raw_risk_score"] - bod_44100["raw_risk_score"], 4) == pytest.approx(1.5)


def test_p3_bnd_internal_host_no_14day_bod_kev_escalation_and_multi_cve_aggregation(
    tmp_path: Path,
) -> None:
    """
    Verify two cross-component seams:
    1. On an INTERNAL host under `--profile bod-26-04`, CISA KEV triggers 14-day P1, while a
       non-CISA VulnCheck KEV++ + EUVD exploited CVE MUST NOT trigger 14-day P1.
    2. A single multi-CVE finding linking one VulnCheck KEV++ CVE and one EUVD-exploited CVE
       aggregates both signals with the capped +1.5 bonus under `--profile default`.
    """
    work = tmp_path / "seam"
    work.mkdir()

    scan_xml = """<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
  <Policy><policyName>Internal &amp; Multi-CVE Seam</policyName></Policy>
  <Report name="Seam Report">
    <ReportHost name="10.20.2.10">
      <HostProperties>
        <tag name="host-ip">10.20.2.10</tag>
        <tag name="host-fqdn">internal-db.acme.test</tag>
        <tag name="Credentialed_checks">yes</tag>
      </HostProperties>
      <ReportItem port="5432" svc_name="postgresql" protocol="tcp" severity="2" pluginID="720001" pluginName="Internal Non-CISA Multi-CVE Finding" pluginFamily="General">
        <description>Legacy diagnostic handler affecting two tracked advisories.</description>
        <solution>Upgrade package during scheduled maintenance.</solution>
        <plugin_output>Observed version 4.1.0 on internal port 5432.</plugin_output>
        <cve>CVE-2025-61001</cve>
        <cve>CVE-2025-61002</cve>
        <cwe>CWE-400</cwe>
        <cvss3_base_score>5.3</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L</cvss3_vector>
      </ReportItem>
      <ReportItem port="5433" svc_name="postgresql" protocol="tcp" severity="2" pluginID="720002" pluginName="Internal CISA KEV Control Finding" pluginFamily="General">
        <description>Legacy internal service matched in statutory CISA KEV.</description>
        <solution>Apply patch within 14 days.</solution>
        <plugin_output>Observed version 4.0.1 on internal port 5433.</plugin_output>
        <cve>CVE-2025-61003</cve>
        <cwe>CWE-400</cwe>
        <cvss3_base_score>5.3</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L</cvss3_vector>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""
    scan_path = work / "seam.nessus"
    scan_path.write_text(scan_xml, encoding="utf-8")

    assets_path = work / "assets.yaml"
    assets_path.write_text(
        "version: v2\n"
        "defaults:\n"
        "  criticality: medium\n"
        "  internet_facing: false\n"
        "rules:\n"
        "  - id: internal-db\n"
        "    aliases:\n"
        '      - "10.20.2.10"\n'
        "    internet_facing: false\n"
        "    criticality: medium\n",
        encoding="utf-8",
    )
    kev_path = work / "kev.json"
    kev_path.write_text(
        json.dumps(
            {
                "catalogVersion": "2026.12.01",
                "dateReleased": "2026-12-01T00:00:00Z",
                "count": 1,
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-61003",
                        "vendorProject": "Acme",
                        "product": "InternalDB",
                        "vulnerabilityName": "InternalDB Issue",
                        "dateAdded": "2026-11-25",
                        "shortDescription": "Exploited internal issue.",
                        "requiredAction": "Patch.",
                        "dueDate": "2026-12-09",
                        "knownRansomwareCampaignUse": "Unknown",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    epss_path = work / "epss.csv"
    epss_path.write_text(
        "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000\n"
        "cve,epss,percentile\n"
        "CVE-2025-61001,0.00500,0.30000\n"
        "CVE-2025-61002,0.00500,0.30000\n"
        "CVE-2025-61003,0.00500,0.30000\n",
        encoding="utf-8",
    )
    vc_path = work / "vc.json"
    vc_path.write_text(
        json.dumps({"data": [{"cve": ["CVE-2025-61001"], "knownRansomwareCampaignUse": "Known"}]}),
        encoding="utf-8",
    )
    euvd_path = work / "euvd.json"
    euvd_path.write_text(
        json.dumps({"items": [{"id": "EUVD-2025-61002", "aliases": "CVE-2025-61002", "exploited": True, "baseScore": 6.5}]}),
        encoding="utf-8",
    )

    db_path = tmp_path / "seam.vpp.db"
    for run_id, profile in (("seam-bod", "bod-26-04"), ("seam-default", "default")):
        rc = cli_main(
            [
                "scan",
                str(scan_path),
                "--db",
                str(db_path),
                "--assets",
                str(assets_path),
                "--profile",
                profile,
                "--offline",
                "--no-nvd",
                "--no-exploit",
                "--kev-feed",
                str(kev_path),
                "--epss-feed",
                str(epss_path),
                "--vulncheck-kev",
                str(vc_path),
                "--euvd",
                str(euvd_path),
                "--run-id",
                run_id,
            ]
        )
        assert rc == 0

    with VppDatabase(db_path, read_only=True) as db:
        bod_rows, _ = query_findings_page(db, "seam-bod", limit=20)
        bod_multi = next(r for r in bod_rows if "CVE-2025-61001" in (r.get("cves") or []))
        bod_cisa = _find_by_cve(bod_rows, "CVE-2025-61003")

        bod_multi_det = get_finding_detail(db, "seam-bod", str(bod_multi["finding_id"]))
        bod_cisa_det = get_finding_detail(db, "seam-bod", str(bod_cisa["finding_id"]))
        assert bod_multi_det is not None and bod_cisa_det is not None

        # Internal non-CISA multi-CVE finding aggregates BOTH VulnCheck + EUVD without 14-day BOD KEV escalation
        assert bod_multi_det["in_kev"] is False
        assert bod_multi_det["in_vulncheck_kev"] is True
        assert bod_multi_det["vulncheck_ransomware"] is True
        assert bod_multi_det["euvd_id"] == "EUVD-2025-61002"
        assert bod_multi_det["euvd_exploited"] is True
        assert bod_multi_det["euvd_score"] == pytest.approx(6.5)
        assert bod_multi_det["priority_tier"] != "P1"
        assert bod_multi_det["sla_days"] is None
        assert bod_multi_det["sla_bucket"] == "Fix on Upgrade"
        assert bod_multi_det["score_trace"]["extended_intel_bonus"] == 0.0

        # Internal CISA KEV control DOES trigger statutory 14-day P1
        assert bod_cisa_det["in_kev"] is True
        assert bod_cisa_det["priority_tier"] == "P1"
        assert bod_cisa_det["sla_days"] == 14
        assert bod_cisa_det["sla_bucket"] == "14-day"

        # Under default profile, the same multi-CVE finding gets the union capped +1.5 bonus
        def_rows, _ = query_findings_page(db, "seam-default", limit=20)
        def_multi = next(r for r in def_rows if "CVE-2025-61001" in (r.get("cves") or []))
        def_multi_det = get_finding_detail(db, "seam-default", str(def_multi["finding_id"]))
        assert def_multi_det is not None
        assert def_multi_det["score_trace"]["extended_intel_bonus"] == pytest.approx(1.5)
        assert def_multi_det["score_trace"]["extended_intel_reasons"] == [
            "vulncheck_kev_verified_exploitation",
            "enisa_euvd_exploited",
            "extended_intel_bonus_capped",
        ]

        counts = get_run_summary_counts(db, "seam-bod")
        assert counts["kev_findings"] == 1
        assert counts["vulncheck_kev_findings"] == 1
        assert counts["euvd_exploited_findings"] == 1


# ===========================================================================
# Pillar 4: Adversarial Gate Tests (Adv)
# ===========================================================================


def test_p4_adv_offline_blocks_online_refresh_and_cli_with_zero_sockets_or_dns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify `--offline` blocks online refresh APIs and CLI with exit 2 and ZERO socket/DNS/HTTP calls."""
    net_calls = _install_network_tripwires(monkeypatch)
    monkeypatch.setenv("VULNCHECK_API_TOKEN", "dummy_token_for_offline_gate")
    cache = VulnCheckEuvdCache(cache_dir=tmp_path / "offline_cache")

    with pytest.raises(RuntimeError, match="--offline"):
        refresh_vulncheck_kev_online(cache=cache, offline=True)

    with pytest.raises(RuntimeError, match="--offline"):
        refresh_euvd_online(cache=cache, offline=True)

    for argv in (
        ["intel", "sync", "--offline", "--vulncheck-online"],
        ["intel", "sync", "--offline", "--euvd-online"],
        ["intel", "sync", "--offline", "--vulncheck-online", "--euvd-online"],
        ["intel", "refresh", "--offline", "--vulncheck-online", "--euvd-online"],
    ):
        rc = cli_main(argv)
        err = capsys.readouterr().err
        assert rc == 2
        assert "--offline" in err.lower()

    assert net_calls == []


def test_p4_adv_ssrf_https_url_host_idna_backslash_creds_and_dns_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify HTTPS-only, IP/host/IDNA/backslash/creds SSRF gates and DNS-rebinding checks fail closed before dialing."""
    cache = VulnCheckEuvdCache(cache_dir=tmp_path / "ssrf_cache")
    monkeypatch.setenv("VULNCHECK_API_TOKEN", "dummy_token_for_ssrf_gate")
    net_calls = _install_network_tripwires(monkeypatch)

    adversarial_urls = [
        "http://api.vulncheck.com/v3/index/vulncheck-kev",
        "ftp://api.vulncheck.com/v3/index/vulncheck-kev",
        "https://127.0.0.1/v3/index/vulncheck-kev",
        "https://[::1]/v3/index/vulncheck-kev",
        "https://localhost/v3/index/vulncheck-kev",
        "https://sub.localhost/v3/index/vulncheck-kev",
        "https://10.0.0.1/v3/index/vulncheck-kev",
        "https://172.16.0.1/v3/index/vulncheck-kev",
        "https://192.168.1.1/v3/index/vulncheck-kev",
        "https://100.64.0.1/v3/index/vulncheck-kev",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/feed",
        "https://device.local/feed",
        "https://[::ffff:127.0.0.1]/feed",
        "https://[::ffff:169.254.169.254]/feed",
        "https://2130706433/feed",
        "https://0x7f000001/feed",
        # IDNA fullwidth Unicode spoofing -> normalizes to localhost / 127.0.0.1 / .local
        "https://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/feed",
        "https://\uff11\uff12\uff17\uff0e\uff10\uff0e\uff10\uff0e\uff11/feed",
        "https://api.example\uff0e\uff4c\uff4f\uff43\uff41\uff4c/feed",
        # Backslash authority confusion
        "https://api.vulncheck.com\\@127.0.0.1/feed",
        "https://127.0.0.1\\@api.vulncheck.com/feed",
        # Embedded URL credentials
        "https://user:pass@api.vulncheck.com/v3/index/vulncheck-kev",
        "https://token@euvdservices.enisa.europa.eu/api/exploitedvulnerabilities",
        # Control characters and IPv6 zone identifier
        "https://api.vulncheck.com/feed\r\nX-Inject: 1",
        "https://[fe80::1%25eth0]/feed",
    ]

    for bad_url in adversarial_urls:
        with pytest.raises(ValueError):
            refresh_vulncheck_kev_online(cache=cache, endpoint_url=bad_url, offline=False)
        with pytest.raises(ValueError):
            refresh_euvd_online(cache=cache, endpoint_url=bad_url, offline=False)

    # Zero DNS or socket calls for any rejected URL
    assert net_calls == []

    # DNS resolution returning loopback/private/metadata/mixed IPs fails closed before dialing
    for dns_answers in (
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))],
        [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
        [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0))],
        [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443)),
        ],
    ):
        monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, type=0, _ans=dns_answers: _ans)
        with pytest.raises(ValueError, match="non-routable IP"):
            refresh_vulncheck_kev_online(
                cache=cache,
                endpoint_url="https://rebind.example.com/v3/index/vulncheck-kev",
                offline=False,
            )
        with pytest.raises(ValueError, match="non-routable IP"):
            refresh_euvd_online(
                cache=cache,
                endpoint_url="https://rebind.example.com/api/exploitedvulnerabilities",
                offline=False,
            )

    # Still zero dials / HTTP sends
    assert net_calls == []


def test_p4_adv_http_redirects_pinned_peer_mismatch_and_oversized_responses_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify HTTP 3xx redirects, pinned peer-IP mismatch, and oversized/malformed Content-Length fail closed."""
    cache = VulnCheckEuvdCache(cache_dir=tmp_path / "redir_cache")
    monkeypatch.setenv("VULNCHECK_API_TOKEN", "dummy_token_for_redirect_gate")
    monkeypatch.setattr(
        vc_euvd_mod,
        "_resolve_and_validate_public_ip",
        lambda host, port, *, label: "93.184.216.34",
    )

    for status_code in (301, 302, 303, 307, 308):
        seen_allow_redirects: List[Optional[bool]] = []
        orig_request = requests.Session.request

        def _intercept_send(
            self: requests.Session,
            request: requests.PreparedRequest,
            _code: int = status_code,
            **kwargs: Any,
        ) -> requests.Response:
            return _make_synthetic_response(
                _code,
                headers={"Location": "https://169.254.169.254/latest/meta-data/"},
                url=str(request.url),
            )

        def _spy_request(self: requests.Session, method: str, url: str, **kwargs: Any) -> requests.Response:
            seen_allow_redirects.append(kwargs.get("allow_redirects"))
            return orig_request(self, method, url, **kwargs)

        monkeypatch.setattr(requests.Session, "send", _intercept_send)
        monkeypatch.setattr(requests.Session, "request", _spy_request)

        with pytest.raises(ValueError, match="redirect"):
            refresh_vulncheck_kev_online(cache=cache, offline=False)
        with pytest.raises(ValueError, match="redirect"):
            refresh_euvd_online(cache=cache, offline=False)

        assert seen_allow_redirects == [False, False]
        monkeypatch.setattr(requests.Session, "request", orig_request)

    # Cache remains unmodified after rejected redirects
    assert cache.metadata()["vulncheck_kev_count"] == 0
    assert cache.metadata()["euvd_count"] == 0

    # Oversized / malformed Content-Length and streaming body cap fail closed
    resp_cl_huge = _make_synthetic_response(200, body=b"[]", headers={"Content-Length": str(MAX_SNAPSHOT_BYTES + 1)})
    with pytest.raises(ValueError, match="Content-Length"):
        _read_bounded_http_response(resp_cl_huge, max_bytes=MAX_SNAPSHOT_BYTES, label="test")

    resp_cl_bad = _make_synthetic_response(200, body=b"[]", headers={"Content-Length": "not-a-number"})
    with pytest.raises(ValueError, match="malformed Content-Length"):
        _read_bounded_http_response(resp_cl_bad, max_bytes=MAX_SNAPSHOT_BYTES, label="test")

    resp_stream_over = _make_synthetic_response(200, body=b"x" * 2048)
    with pytest.raises(ValueError, match="exceeds maximum allowed limit"):
        _read_bounded_http_response(resp_stream_over, max_bytes=1024, label="test")

    # Pinned adapter rejects socket whose peer IP mismatches the pre-validated public IP
    class _FakePool:
        ConnectionCls: Any = None

    class _FakeSock:
        def __init__(self, peer_ip: str) -> None:
            self._peer_ip = peer_ip
            self.closed = False

        def getpeername(self) -> Tuple[str, int]:
            return (self._peer_ip, 443)

        def close(self) -> None:
            self.closed = True

    adapter = _PinnedIntelHTTPSAdapter("93.184.216.34")
    pool = _FakePool()
    adapter._pin_pool_connection(pool)
    conn_cls = pool.ConnectionCls

    bad_sock = _FakeSock("127.0.0.1")
    monkeypatch.setattr(vc_euvd_mod.HTTPSConnection, "_new_conn", lambda self: bad_sock)
    conn_inst = conn_cls("api.vulncheck.com", 443)
    with pytest.raises(ValueError, match="unexpected IP"):
        conn_inst._new_conn()
    assert bad_sock.closed is True


def test_p4_adv_sqlite_cache_tamper_forged_sig_and_hmac_downgrade_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 1-byte DB tamper, missing/orphan/forged .sig.json, and HMAC downgrade/wrong-key all fail closed with ValueError."""
    # 1. 1-byte DB tamper
    dir_tamper = tmp_path / "tamper_db"
    c_tamper = VulnCheckEuvdCache(cache_dir=dir_tamper)
    c_tamper.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-71001")])
    raw = bytearray(c_tamper.db_path.read_bytes())
    raw[-1] ^= 0x01
    c_tamper.db_path.write_bytes(bytes(raw))
    os.chmod(c_tamper.db_path, 0o600)

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        VulnCheckEuvdCache(cache_dir=dir_tamper, create_if_missing=False)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        c_tamper.lookup_cve("CVE-2025-71001")

    # 2. Missing .sig.json sidecar
    dir_nosig = tmp_path / "missing_sig"
    c_nosig = VulnCheckEuvdCache(cache_dir=dir_nosig)
    c_nosig.sig_path.unlink()
    with pytest.raises(ValueError, match="Missing"):
        VulnCheckEuvdCache(cache_dir=dir_nosig, create_if_missing=False)

    # 3. Orphan .sig.json without DB file
    dir_orphan = tmp_path / "orphan_sig"
    c_orphan = VulnCheckEuvdCache(cache_dir=dir_orphan)
    c_orphan.db_path.unlink()
    with pytest.raises(ValueError, match="Orphan"):
        VulnCheckEuvdCache(cache_dir=dir_orphan, create_if_missing=True)

    # 4. Forged / corrupted .sig.json variants
    dir_forged = tmp_path / "forged_sig"
    c_forged = VulnCheckEuvdCache(cache_dir=dir_forged)
    valid_sha = hashlib.sha256(c_forged.db_path.read_bytes()).hexdigest()

    forged_payloads = [
        json.dumps({"schema_version": 1, "mode": "sha256", "sha256": "0" * 64}),
        json.dumps({"schema_version": 99, "mode": "sha256", "sha256": valid_sha}),
        json.dumps({"schema_version": True, "mode": "sha256", "sha256": valid_sha}),
        json.dumps({"schema_version": 1, "mode": "md5", "sha256": valid_sha}),
        '{"schema_version": 1, "mode": "sha256", "sha256": NaN}',
        "{corrupt-json",
    ]
    for bad_sig in forged_payloads:
        c_forged.sig_path.write_text(bad_sig, encoding="utf-8")
        os.chmod(c_forged.sig_path, 0o600)
        with pytest.raises(ValueError):
            VulnCheckEuvdCache(cache_dir=dir_forged, create_if_missing=False)

    # 5. HMAC downgrade: signed with VP_SQLITE_HMAC_KEY, then opened WITHOUT key -> fail closed!
    dir_hmac = tmp_path / "hmac_downgrade"
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "strong-signing-key")
    c_hmac = VulnCheckEuvdCache(cache_dir=dir_hmac)
    c_hmac.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-71002")])

    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    with pytest.raises(ValueError, match="HMAC verification key"):
        VulnCheckEuvdCache(cache_dir=dir_hmac, create_if_missing=False)

    # Wrong HMAC key -> fail closed!
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "wrong-signing-key")
    with pytest.raises(ValueError, match="HMAC-SHA256 verification failed"):
        VulnCheckEuvdCache(cache_dir=dir_hmac, create_if_missing=False)

    # Forged hmac_sha256 digest with valid SHA-256 -> fail closed!
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "strong-signing-key")
    sig_obj = json.loads(c_hmac.sig_path.read_text(encoding="utf-8"))
    sig_obj["hmac_sha256"] = "a" * 64
    c_hmac.sig_path.write_text(json.dumps(sig_obj), encoding="utf-8")
    os.chmod(c_hmac.sig_path, 0o600)
    with pytest.raises(ValueError, match="HMAC-SHA256 verification failed"):
        VulnCheckEuvdCache(cache_dir=dir_hmac, create_if_missing=False)

    # 6. Plain SHA-256 cache opened when VP_SQLITE_HMAC_KEY is set -> downgrade rejected!
    dir_plain = tmp_path / "plain_then_hmac"
    monkeypatch.delenv("VP_SQLITE_HMAC_KEY", raising=False)
    VulnCheckEuvdCache(cache_dir=dir_plain)
    monkeypatch.setenv("VP_SQLITE_HMAC_KEY", "mandatory-key")
    with pytest.raises(ValueError, match="downgrade"):
        VulnCheckEuvdCache(cache_dir=dir_plain, create_if_missing=False)


def test_p4_adv_sqlite_cache_permissions_sidecars_and_symlinks_fail_closed(tmp_path: Path) -> None:
    """Verify permissive 0o644 perms, pre-existing -wal/-journal/-shm sidecars, and symlink DB/sig/snapshots all raise ValueError."""
    # 1. Group/world-readable 0o644 DB file and .sig.json sidecar
    dir_perm = tmp_path / "perm_gate"
    c_perm = VulnCheckEuvdCache(cache_dir=dir_perm)
    os.chmod(c_perm.db_path, 0o644)
    with pytest.raises(ValueError, match="owner-only"):
        VulnCheckEuvdCache(cache_dir=dir_perm, create_if_missing=False)
    os.chmod(c_perm.db_path, 0o600)

    os.chmod(c_perm.sig_path, 0o644)
    with pytest.raises(ValueError, match="owner-only"):
        VulnCheckEuvdCache(cache_dir=dir_perm, create_if_missing=False)
    os.chmod(c_perm.sig_path, 0o600)

    # 2. Pre-existing SQLite -wal, -journal, and -shm sidecars at rest
    for sidecar_suffix in ("-wal", "-journal", "-shm"):
        sidecar = Path(f"{c_perm.db_path}{sidecar_suffix}")
        sidecar.write_bytes(b"rogue-sidecar")
        os.chmod(sidecar, 0o600)
        with pytest.raises(ValueError, match="journal/WAL sidecar"):
            VulnCheckEuvdCache(cache_dir=dir_perm, create_if_missing=False)
        sidecar.unlink()

    # 3. Symlink DB file
    real_dir = tmp_path / "real_cache"
    real_cache = VulnCheckEuvdCache(cache_dir=real_dir)

    sym_db_dir = tmp_path / "sym_db_dir"
    sym_db_dir.mkdir(mode=0o700)
    (sym_db_dir / DEFAULT_CACHE_FILENAME).symlink_to(real_cache.db_path)
    (sym_db_dir / f"{DEFAULT_CACHE_FILENAME}.sig.json").write_bytes(real_cache.sig_path.read_bytes())
    os.chmod(sym_db_dir / f"{DEFAULT_CACHE_FILENAME}.sig.json", 0o600)
    with pytest.raises(ValueError, match="symlink"):
        VulnCheckEuvdCache(cache_dir=sym_db_dir, create_if_missing=False)

    # 4. Symlink .sig.json sidecar
    sym_sig_dir = tmp_path / "sym_sig_dir"
    sym_sig_dir.mkdir(mode=0o700)
    (sym_sig_dir / DEFAULT_CACHE_FILENAME).write_bytes(real_cache.db_path.read_bytes())
    os.chmod(sym_sig_dir / DEFAULT_CACHE_FILENAME, 0o600)
    (sym_sig_dir / f"{DEFAULT_CACHE_FILENAME}.sig.json").symlink_to(real_cache.sig_path)
    with pytest.raises(ValueError, match="symlink"):
        VulnCheckEuvdCache(cache_dir=sym_sig_dir, create_if_missing=False)

    # 5. Symlink cache directory
    sym_cache_dir = tmp_path / "sym_cache_dir"
    sym_cache_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="symlink"):
        VulnCheckEuvdCache(cache_dir=sym_cache_dir, create_if_missing=False)

    # 6. Symlink snapshot inputs rejected fail-closed in loaders AND CLI
    real_vc = tmp_path / "real_vc.json"
    real_vc.write_text('{"data": [{"cve": ["CVE-2025-72001"]}]}', encoding="utf-8")
    sym_vc = tmp_path / "sym_vc.json"
    sym_vc.symlink_to(real_vc)
    with pytest.raises(ValueError, match="symlink"):
        load_vulncheck_kev_snapshot(sym_vc)

    real_euvd = tmp_path / "real_euvd.json"
    real_euvd.write_text('{"items": [{"id": "EUVD-2025-72001", "aliases": "CVE-2025-72001", "exploited": true}]}', encoding="utf-8")
    sym_euvd = tmp_path / "sym_euvd.json"
    sym_euvd.symlink_to(real_euvd)
    with pytest.raises(ValueError, match="symlink"):
        load_euvd_snapshot(sym_euvd)

    assert cli_main(["intel", "sync", "--vulncheck-kev", str(sym_vc)]) == 1
    assert cli_main(["intel", "sync", "--euvd", str(sym_euvd)]) == 1


def test_p4_adv_nan_infinity_bool_euvd_scores_and_malformed_snapshots_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify NaN/Infinity/bool EUVD scores, non-finite JSON constants, malformed payloads, and bad auth env values fail closed."""
    # 1. Direct EuvdRecord and ExtendedIntelOverlay reject NaN, Infinity, -Infinity, bool, and out-of-range scores
    for bad_score in (float("nan"), float("inf"), float("-inf"), True, False, -0.1, 10.1, "NaN", "Infinity"):
        with pytest.raises(ValueError):
            EuvdRecord(cve_id="CVE-2025-73001", euvd_id="EUVD-2025-73001", euvd_score=bad_score)
        with pytest.raises(ValueError):
            ExtendedIntelOverlay(cve_id="CVE-2025-73001", euvd_id="EUVD-2025-73001", euvd_score=bad_score)

    # VulnCheckKevRecord strict integer / CVE ID validation
    with pytest.raises(ValueError):
        VulnCheckKevRecord(cve_id="CVE-2025-73001", xdb_count=True)
    with pytest.raises(ValueError):
        VulnCheckKevRecord(cve_id="CVE-2025-73001", reported_exploitation_count=-1)
    with pytest.raises(ValueError):
        VulnCheckKevRecord(cve_id="'; DROP TABLE vulncheck_kev; --")

    # 2. Raw JSON / JSONL non-finite constants (NaN / Infinity / -Infinity) fail closed with ValueError
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        bad_euvd_json = tmp_path / f"euvd_{bad_const}.json"
        bad_euvd_json.write_text(
            '{"items": [{"id": "EUVD-2025-73002", "aliases": "CVE-2025-73002", "baseScore": ' + bad_const + "}]}",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="non-finite JSON"):
            load_euvd_snapshot(bad_euvd_json)

        bad_euvd_jsonl = tmp_path / f"euvd_{bad_const}.jsonl"
        bad_euvd_jsonl.write_text(
            '{"id": "EUVD-2025-73002", "aliases": "CVE-2025-73002", "baseScore": ' + bad_const + "}\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="non-finite JSON"):
            load_euvd_snapshot(bad_euvd_jsonl)

        bad_vc_json = tmp_path / f"vc_{bad_const}.json"
        bad_vc_json.write_text(
            '{"data": [{"cve": ["CVE-2025-73002"], "xdb_count": ' + bad_const + "}]}",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="non-finite JSON"):
            load_vulncheck_kev_snapshot(bad_vc_json)

    # 3. JSON boolean score and CSV string NaN/Infinity never leak invalid types into EuvdRecord.euvd_score
    bool_score_json = tmp_path / "euvd_bool_score.json"
    bool_score_json.write_text(
        json.dumps(
            {
                "items": [
                    {"id": "EUVD-2025-73003", "aliases": "CVE-2025-73003", "exploited": True, "baseScore": True},
                    {"id": "EUVD-2025-73004", "aliases": "CVE-2025-73004", "exploited": False, "baseScore": "NaN"},
                    {"id": "EUVD-2025-73005", "aliases": "CVE-2025-73005", "exploited": False, "baseScore": "Infinity"},
                ]
            }
        ),
        encoding="utf-8",
    )
    sanitized = load_euvd_snapshot(bool_score_json)
    assert sanitized["CVE-2025-73003"].euvd_score is None
    assert sanitized["CVE-2025-73004"].euvd_score is None
    assert sanitized["CVE-2025-73005"].euvd_score is None

    # 4. NUL bytes, invalid UTF-8, and directory inputs fail closed
    nul_snap = tmp_path / "nul.json"
    nul_snap.write_bytes(b'{"items": []}\x00')
    with pytest.raises(ValueError, match="NUL"):
        load_euvd_snapshot(nul_snap)

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\xfa")
    with pytest.raises(ValueError, match="UTF-8"):
        load_vulncheck_kev_snapshot(bad_utf8)

    dir_as_snap = tmp_path / "snap_dir"
    dir_as_snap.mkdir()
    with pytest.raises(ValueError, match="non-regular"):
        load_vulncheck_kev_snapshot(dir_as_snap)

    # 5. Auth env validation in refresh_vulncheck_kev_online fails closed before DNS/dialing
    net_calls = _install_network_tripwires(monkeypatch)
    cache = VulnCheckEuvdCache(cache_dir=tmp_path / "auth_env_cache")
    with pytest.raises(ValueError, match="never a raw credential"):
        refresh_vulncheck_kev_online(cache=cache, api_token_env="vc_live_raw-secret=123", offline=False)
    monkeypatch.delenv("UNSET_VC_ENV_VAR", raising=False)
    with pytest.raises(ValueError, match="unset or empty"):
        refresh_vulncheck_kev_online(cache=cache, api_token_env="UNSET_VC_ENV_VAR", offline=False)
    monkeypatch.setenv("CRLF_VC_ENV", "tok\r\nX-Inject: 1")
    with pytest.raises(ValueError, match="control characters"):
        refresh_vulncheck_kev_online(cache=cache, api_token_env="CRLF_VC_ENV", offline=False)
    assert net_calls == []


def test_p4_adv_tampered_and_permissive_cache_blocks_scan_auto_discovery_and_status(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify tampered or permissive cached SQLite DB is flagged by `vpp intel status` and fails closed on `vpp scan`."""
    fx = _write_overlay_scan_fixture(tmp_path / "fx")
    db_path = tmp_path / "fail_closed_auto.vpp.db"

    rc_sync = cli_main(
        [
            "intel",
            "sync",
            "--vulncheck-kev",
            str(fx["vulncheck"]),
            "--euvd",
            str(fx["euvd"]),
        ]
    )
    assert rc_sync == 0
    capsys.readouterr()

    cache_dir = AppPaths.resolve().cache_dir
    vc_db = cache_dir / DEFAULT_CACHE_FILENAME
    orig_bytes = vc_db.read_bytes()

    # 1. Permissive 0o644 cache -> status reports world-writable, `vpp scan` fails closed (exit 1)
    os.chmod(vc_db, 0o644)
    rc_st_perm = cli_main(["intel", "status", "--feed", "vulncheck", "--json"])
    assert rc_st_perm == 0
    st_perm = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
    assert st_perm["health"] == "world-writable"
    assert st_perm["rows"] == 0

    rc_scan_perm = cli_main(
        [
            "scan",
            str(fx["scan"]),
            "--db",
            str(db_path),
            "--offline",
            "--no-nvd",
            "--no-exploit",
            "--kev-feed",
            str(fx["kev"]),
            "--epss-feed",
            str(fx["epss"]),
        ]
    )
    err_perm = capsys.readouterr().err
    assert rc_scan_perm == 1
    assert "integrity or load failure" in err_perm.lower()

    # 2. Restore 0o600, then tamper 1 byte -> status reports tampered, `vpp scan` fails closed (exit 1)
    os.chmod(vc_db, 0o600)
    tampered = bytearray(orig_bytes)
    tampered[-1] ^= 0xFF
    vc_db.write_bytes(bytes(tampered))
    os.chmod(vc_db, 0o600)

    rc_st_tamper = cli_main(["intel", "status", "--feed", "vulncheck", "--json"])
    assert rc_st_tamper == 0
    st_tamper = json.loads(capsys.readouterr().out)["vulncheck_euvd"]
    assert st_tamper["health"] == "tampered"
    assert st_tamper["rows"] == 0

    rc_scan_tamper = cli_main(
        [
            "scan",
            str(fx["scan"]),
            "--db",
            str(db_path),
            "--offline",
            "--no-nvd",
            "--no-exploit",
            "--kev-feed",
            str(fx["kev"]),
            "--epss-feed",
            str(fx["epss"]),
        ]
    )
    err_tamper = capsys.readouterr().err
    assert rc_scan_tamper == 1
    assert "integrity or load failure" in err_tamper.lower()


def test_concurrent_writer_and_reader_cross_process_flock_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify cross-process `fcntl.flock` synchronization on `<db_path>.lock`:
    (a) concurrent writer (`save_vulncheck_records`/`save_euvd_records`) and readers
        serialize cleanly without false journal-sidecar or SHA-256 mismatch errors,
        and read-only mounts without `.lock` degrade cleanly;
    (b) symlinked (intact/dangling) and non-regular `<db_path>.lock` files fail closed.
    """
    cache_dir = tmp_path / "flock_sync_cache"
    writer_cache = VulnCheckEuvdCache(cache_dir=cache_dir)
    assert writer_cache.lock_path == Path(f"{writer_cache.db_path}.lock")
    writer_cache.save_vulncheck_records(
        [VulnCheckKevRecord(cve_id="CVE-2025-88001", vulncheck_ransomware=True)],
        source="init_vc.json",
    )
    writer_cache.save_euvd_records(
        [EuvdRecord(cve_id="CVE-2025-88001", euvd_id="EUVD-2025-88001", euvd_exploited=True, euvd_score=8.8)],
        source="init_euvd.json",
    )

    if vc_euvd_mod.fcntl is not None:
        assert stat.S_IMODE(os.lstat(writer_cache.lock_path).st_mode) == 0o600

        # (a1) Deterministic cross-process LOCK_EX barrier: child holds LOCK_EX while a transient
        #      SQLite `-journal` sidecar is present; reader thread must block on LOCK_SH and only
        #      proceed once the child removes `-journal` and releases LOCK_EX.
        hold_script = (
            "import fcntl, os, sys\n"
            "lock_p, journal_p = sys.argv[1], sys.argv[2]\n"
            "fd = os.open(lock_p, os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0))\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            "with open(journal_p, 'wb') as jf:\n"
            "    jf.write(b'simulated-inflight-journal')\n"
            "os.chmod(journal_p, 0o600)\n"
            "sys.stdout.write('LOCKED\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stdin.readline()\n"
            "os.unlink(journal_p)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
            "sys.stdout.write('RELEASED\\n')\n"
            "sys.stdout.flush()\n"
        )
        journal_path = Path(f"{writer_cache.db_path}-journal")
        orig_flock = vc_euvd_mod.fcntl.flock
        reader_entering_sh = threading.Event()
        reader_done = threading.Event()
        reader_errors: List[BaseException] = []
        reader_result: Dict[str, Any] = {}

        def _observed_flock(fd_num: int, operation: int) -> None:
            if operation == vc_euvd_mod.fcntl.LOCK_SH:
                reader_entering_sh.set()
            orig_flock(fd_num, operation)

        proc_hold = subprocess.Popen(
            [sys.executable, "-c", hold_script, str(writer_cache.lock_path), str(journal_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc_hold.stdout is not None and proc_hold.stdin is not None
            assert proc_hold.stdout.readline().strip() == "LOCKED"
            assert os.path.lexists(str(journal_path))

            monkeypatch.setattr(vc_euvd_mod.fcntl, "flock", _observed_flock)

            def _reader_worker() -> None:
                try:
                    ro = VulnCheckEuvdCache(cache_dir=cache_dir, create_if_missing=False)
                    reader_result["meta"] = ro.metadata()
                    reader_result["ov"] = ro.lookup_cve("CVE-2025-88001")
                except BaseException as exc:
                    reader_errors.append(exc)
                finally:
                    reader_done.set()

            reader_thread = threading.Thread(target=_reader_worker, daemon=True)
            reader_thread.start()

            assert reader_entering_sh.wait(timeout=5.0), "Reader thread never reached LOCK_SH"
            assert not reader_done.is_set(), "Reader bypassed cross-process LOCK_EX!"

            proc_hold.stdin.write("RELEASE\n")
            proc_hold.stdin.flush()
            proc_hold.stdin.close()
            assert proc_hold.stdout.readline().strip() == "RELEASED"
            assert proc_hold.wait(timeout=10.0) == 0

            reader_thread.join(timeout=10.0)
            assert not reader_thread.is_alive()
            assert reader_errors == []
            assert reader_result["meta"]["vulncheck_kev_count"] == 1
            assert reader_result["ov"] is not None
            assert reader_result["ov"].euvd_id == "EUVD-2025-88001"
        finally:
            monkeypatch.setattr(vc_euvd_mod.fcntl, "flock", orig_flock)
            if proc_hold.poll() is None:
                proc_hold.kill()
                proc_hold.wait(timeout=5.0)
            if os.path.lexists(str(journal_path)):
                os.unlink(str(journal_path))

        # (a2) Live cross-process writer performing repeated save_vulncheck_records + save_euvd_records
        #      concurrently with parent read-only opens, metadata(), lookup_cve(), and lookup_many().
        src_root = str(Path(__file__).resolve().parents[1] / "src")
        child_env = os.environ.copy()
        existing_pp = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root

        writer_script = (
            "import sys\n"
            "from vulnparse_pin.utils.vulncheck_euvd import (\n"
            "    EuvdRecord, VulnCheckEuvdCache, VulnCheckKevRecord\n"
            ")\n"
            "cache = VulnCheckEuvdCache(cache_dir=sys.argv[1])\n"
            "sys.stdout.write('STARTED\\n')\n"
            "sys.stdout.flush()\n"
            "for i in range(1, 13):\n"
            "    cve = f'CVE-2025-{88100 + i}'\n"
            "    cache.save_vulncheck_records([VulnCheckKevRecord(cve_id=cve, xdb_count=i)], source=f'vc_{i}.json')\n"
            "    cache.save_euvd_records(\n"
            "        [EuvdRecord(cve_id=cve, euvd_id=f'EUVD-2025-{88100 + i}', euvd_exploited=True, euvd_score=7.5)],\n"
            "        source=f'euvd_{i}.json',\n"
            "    )\n"
            "sys.stdout.write('DONE\\n')\n"
            "sys.stdout.flush()\n"
        )
        proc_writer = subprocess.Popen(
            [sys.executable, "-c", writer_script, str(cache_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=child_env,
        )
        try:
            assert proc_writer.stdout is not None and proc_writer.stderr is not None
            assert proc_writer.stdout.readline().strip() == "STARTED"

            reads_completed = 0
            while proc_writer.poll() is None or reads_completed < 5:
                ro_live = VulnCheckEuvdCache(cache_dir=cache_dir, create_if_missing=False)
                meta_live = ro_live.metadata()
                assert meta_live["vulncheck_kev_count"] >= 1
                assert ro_live.lookup_cve("CVE-2025-88001") is not None
                batch_live = ro_live.lookup_many(["CVE-2025-88001", "CVE-2025-88101"])
                assert "CVE-2025-88001" in batch_live
                reads_completed += 1
                if reads_completed >= 40 and proc_writer.poll() is not None:
                    break

            remaining_out, child_err = proc_writer.communicate(timeout=30.0)
            assert proc_writer.returncode == 0, f"Child writer failed: {child_err}"
            assert "DONE" in remaining_out
        finally:
            if proc_writer.poll() is None:
                proc_writer.kill()
                proc_writer.wait(timeout=5.0)

        final_meta = VulnCheckEuvdCache(cache_dir=cache_dir, create_if_missing=False).metadata()
        assert final_meta["vulncheck_kev_count"] == 13
        assert final_meta["euvd_count"] == 13

        # (a3) Multi-threaded concurrent writer + readers across distinct instances with Barrier (zero sleep)
        barrier = threading.Barrier(3)
        thread_errors: List[BaseException] = []

        def _mt_writer() -> None:
            try:
                c_w = VulnCheckEuvdCache(cache_dir=cache_dir)
                barrier.wait(timeout=5.0)
                for idx in range(1, 9):
                    cve = f"CVE-2025-{88200 + idx}"
                    c_w.save_vulncheck_records([VulnCheckKevRecord(cve_id=cve)], source="mt_vc.json")
                    c_w.save_euvd_records(
                        [EuvdRecord(cve_id=cve, euvd_id=f"EUVD-2025-{88200 + idx}", euvd_exploited=True)],
                        source="mt_euvd.json",
                    )
            except BaseException as exc:
                thread_errors.append(exc)

        def _mt_reader() -> None:
            try:
                barrier.wait(timeout=5.0)
                for _ in range(10):
                    c_r = VulnCheckEuvdCache(cache_dir=cache_dir, create_if_missing=False)
                    assert c_r.metadata()["vulncheck_kev_count"] >= 13
                    assert c_r.lookup_cve("CVE-2025-88001") is not None
            except BaseException as exc:
                thread_errors.append(exc)

        workers = [
            threading.Thread(target=_mt_writer),
            threading.Thread(target=_mt_reader),
            threading.Thread(target=_mt_reader),
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=20.0)
            assert not worker.is_alive()
        assert thread_errors == []
        assert VulnCheckEuvdCache(cache_dir=cache_dir, create_if_missing=False).metadata()["vulncheck_kev_count"] == 21

        # (a4) Read-only directory without `.lock` (e.g. --read-only container / RO mount) degrades cleanly
        ro_dir = tmp_path / "ro_mount_cache"
        ro_setup = VulnCheckEuvdCache(cache_dir=ro_dir)
        ro_setup.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-88099")], source="ro.json")
        ro_setup.lock_path.unlink()
        assert not os.path.lexists(str(ro_setup.lock_path))

        orig_os_open = vc_euvd_mod.os.open

        def _rofs_lock_open(path_arg: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if str(path_arg) == str(ro_setup.lock_path) and (flags & os.O_CREAT):
                raise OSError(errno.EROFS, "Read-only file system")
            return orig_os_open(path_arg, flags, *args, **kwargs)

        monkeypatch.setattr(vc_euvd_mod.os, "open", _rofs_lock_open)
        ro_opened = VulnCheckEuvdCache(cache_dir=ro_dir, create_if_missing=False)
        assert ro_opened.metadata()["vulncheck_kev_count"] == 1
        assert ro_opened.lookup_cve("CVE-2025-88099") is not None
        assert not os.path.lexists(str(ro_setup.lock_path))
        monkeypatch.setattr(vc_euvd_mod.os, "open", orig_os_open)

    # (b) Symlinked (intact & dangling) and non-regular `<db_path>.lock` MUST fail closed
    sym_dir = tmp_path / "sym_lock_cache"
    sym_cache = VulnCheckEuvdCache(cache_dir=sym_dir)
    decoy_target = tmp_path / "lock_decoy.txt"
    decoy_target.write_text("decoy", encoding="utf-8")

    if os.path.lexists(str(sym_cache.lock_path)):
        sym_cache.lock_path.unlink()
    sym_cache.lock_path.symlink_to(decoy_target)

    with pytest.raises(ValueError, match="symlink"):
        VulnCheckEuvdCache(cache_dir=sym_dir, create_if_missing=False)
    with pytest.raises(ValueError, match="symlink"):
        VulnCheckEuvdCache(cache_dir=sym_dir, create_if_missing=True)
    with pytest.raises(ValueError, match="symlink"):
        sym_cache.lookup_cve("CVE-2025-88001")
    with pytest.raises(ValueError, match="symlink"):
        sym_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-88300")])

    # Dangling symlink lockfile also rejected fail-closed
    sym_cache.lock_path.unlink()
    sym_cache.lock_path.symlink_to(tmp_path / "nonexistent_lock_target")
    with pytest.raises(ValueError, match="symlink"):
        VulnCheckEuvdCache(cache_dir=sym_dir, create_if_missing=False)
    with pytest.raises(ValueError, match="symlink"):
        sym_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-88301")])

    # Non-regular directory at `<db_path>.lock` rejected fail-closed
    sym_cache.lock_path.unlink()
    sym_cache.lock_path.mkdir(mode=0o700)
    with pytest.raises(ValueError, match="non-regular"):
        VulnCheckEuvdCache(cache_dir=sym_dir, create_if_missing=False)
    with pytest.raises(ValueError, match="non-regular"):
        sym_cache.save_vulncheck_records([VulnCheckKevRecord(cve_id="CVE-2025-88302")])
