# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""
Deterministic, 100% offline per-scanner / per-source benchmark harness for
VulnParse-Pin v2.2.0.

Benchmarks:
  1. All 9 supported finding formats (+ 3 OCSF sub-variants = 11 parser streams)
     through SchemaDetector, streaming parser iter_batches(), and DuckDB ingestion.
  2. Cross-scanner + Cloud OCSF 9-format fusion, NAT/shadow anti-merge traps,
     full 10-pass v2 DuckDB pipeline (profile="bod-26-04"), and WAL compaction.
  3. Governance, VEX, and extended threat-intelligence overlay sources
     (OpenVEX 0.2.0 + TriageDecisionPass VEX_CONFLICT_OVERRIDE, CycloneDX VEX 1.5,
     GitOps assets.d/ + decisions.d/ overlays, signed VulnCheck/EUVD SQLite cache).
  4. All 11 `vpp assets compile` CMDB & cloud inventory compilers with both
     explicit source and `source="auto"` sniffing plus Draft202012 schema validation.

Usage:
    python benchmarks/bench_per_source.py
    python benchmarks/bench_per_source.py --rows-per-source 40 --cmdb-records 25 --json-out out.json --markdown-out out.md
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass, replace as dc_replace
import gc
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import resource
import secrets
import shutil
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple
from xml.sax.saxutils import escape as xml_escape

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from jsonschema import Draft202012Validator

from vulnparse_pin import __version__ as VPP_VERSION
from vulnparse_pin.app.enrichment import populate_enrichment_snapshots
from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.assets_context import AssetContextMatcher, DecisionsRegistry, _load_schema
from vulnparse_pin.core.classes.dataclass import (
    FeedCachePolicy,
    FeedSpec,
    RunContext,
    Services,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.config_projector import ConfigProjector
from vulnparse_pin.core.inventory_compiler import compile_inventory_sources
from vulnparse_pin.core.passes import run_v2_duckdb_pipeline
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.core.vex import (
    VEX_CONFLICT_OVERRIDE_REASON_CODE,
    load_vex_files,
)
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.storage.db import VppDatabase, open_for_write_non_pfh
from vulnparse_pin.utils.enricher import load_epss, load_kev
from vulnparse_pin.utils.exploit_enrichment_service import load_exploit_data
from vulnparse_pin.utils.feed_cache import FeedCacheManager
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache
from vulnparse_pin.utils.vulncheck_euvd import (
    EuvdRecord,
    VulnCheckEuvdCache,
    VulnCheckKevRecord,
)


# ---------------------------------------------------------------------------
# Deterministic RFC 5737 & Synthetic Catalog Constants
# ---------------------------------------------------------------------------

_TEST_NET_PREFIXES: Tuple[str, ...] = (
    "198.51.100",
    "203.0.113",
    "192.0.2",
)

_SEVERITY_LEVELS: Tuple[Tuple[str, int, int, float, str], ...] = (
    ("Critical", 4, 5, 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
    ("High", 3, 4, 8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    ("Medium", 2, 3, 5.4, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"),
    ("Low", 1, 2, 3.1, "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N"),
)

_CWE_POOL: Tuple[str, ...] = (
    "CWE-78",
    "CWE-79",
    "CWE-89",
    "CWE-94",
    "CWE-200",
    "CWE-287",
    "CWE-306",
    "CWE-502",
    "CWE-798",
    "CWE-918",
)

_DESCRIPTIONS: Tuple[str, ...] = (
    "Remote code execution via unauthenticated request handler allows command execution.",
    "SQL injection in query endpoint enables authentication bypass and record extraction.",
    "Unsafe deserialization allows remote command execution on network service.",
    "Server-side request forgery enables access to instance metadata service.",
    "Administrative management panel exposed with default service credentials.",
    "Outdated TLS cipher configuration identified during service verification.",
)

_NUCLEI_TEMPLATES: Tuple[Tuple[str, str, str, Tuple[str, ...], str], ...] = (
    ("cve-rce-probe", "Remote Code Execution Probe", "critical", ("cve", "rce"), "CWE-94"),
    ("sqli-error-probe", "Error-Based SQL Injection", "high", ("sqli", "owasp-top10"), "CWE-89"),
    ("ssrf-metadata-check", "Cloud Metadata SSRF Check", "high", ("ssrf", "cloud"), "CWE-918"),
    ("default-login-panel", "Default Admin Panel Exposed", "medium", ("panel", "auth"), "CWE-798"),
)

_SAST_RULES: Tuple[Tuple[str, str, str, str, str], ...] = (
    ("python.lang.security.audit.subprocess-shell", "Command Injection via shell invocation", "error", "CWE-78", "8.6"),
    ("python.django.security.injection.sql-raw", "Raw SQL Query String Formatting", "error", "CWE-89", "8.1"),
    ("python.lang.security.deserialization.pickle", "Untrusted Pickle Deserialization", "error", "CWE-502", "9.1"),
    ("python.flask.security.audit.xss-unescaped", "Unescaped Template Output", "warning", "CWE-79", "6.1"),
    ("python.lang.security.audit.ssrf-requests", "Unvalidated URL Passed to HTTP Client", "warning", "CWE-918", "7.5"),
)

_CMDB_SOURCES: Tuple[str, ...] = (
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


@dataclass(frozen=True)
class _SynthHost:
    asset_id: str
    ip: str
    hostname: str
    uri: str
    image: str
    os_name: str
    port: int
    internet_facing: bool
    criticality: str


@dataclass(frozen=True)
class _CloudResourceSpec:
    asset_id: str
    provider: str
    account_id: str
    region: str
    resource_uid: str
    resource_type: str
    ip: str
    hostname: str
    uri: str
    image: str
    tags: Tuple[Tuple[str, str], ...]
    aliases: Tuple[str, ...]
    internet_facing: bool
    criticality: str


# ---------------------------------------------------------------------------
# Sanitization, Timing, RSS & Safe File Output Helpers
# ---------------------------------------------------------------------------


def _test_net_ip(index: int) -> str:
    """Return a deterministic RFC 5737 TEST-NET IPv4 address (.1..250 across 3 /24 blocks)."""
    slot = int(index) % 750
    prefix = _TEST_NET_PREFIXES[slot // 250]
    octet4 = (slot % 250) + 1
    return f"{prefix}.{octet4}"


def _read_ram_gib_rounded() -> Optional[int]:
    """Read total system RAM from /proc/meminfo rounded to nearest integer GiB, or None."""
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return None
    try:
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    kib = int(parts[1])
                    return max(1, int(round(kib / (1024.0 * 1024.0))))
    except OSError:
        return None
    return None


def _collect_environment(
    *,
    seed: int,
    rows_per_source: int,
    cmdb_records: int,
) -> Dict[str, Any]:
    """Return strictly sanitized generic environment metadata (no hostnames, usernames, or paths)."""
    return {
        "python_version": platform.python_version(),
        "platform_system": platform.system(),
        "machine_arch": platform.machine(),
        "cpu_count": os.cpu_count(),
        "ram_gib_rounded": _read_ram_gib_rounded(),
        "vpp_version": str(VPP_VERSION),
        "seed": int(seed),
        "rows_per_source": int(rows_per_source),
        "cmdb_records": int(cmdb_records),
    }


def _current_rss_mib() -> float:
    """Return current resident set size in MiB (VmRSS from /proc/self/status, fallback ru_maxrss)."""
    status_path = Path("/proc/self/status")
    if status_path.is_file():
        try:
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return float(int(parts[1])) / 1024.0
        except OSError:
            pass
    ru_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return float(ru_rss) / (1024.0 * 1024.0)
    return float(ru_rss) / 1024.0


def _ensure_finite_payload(obj: Any, path: str = "root") -> None:
    """Recursively assert all floats in JSON payload are finite (never NaN or Inf)."""
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(f"Non-finite float detected at {path}: {obj!r}")
    elif isinstance(obj, dict):
        for key, val in obj.items():
            _ensure_finite_payload(val, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, val in enumerate(obj):
            _ensure_finite_payload(val, f"{path}[{idx}]")


def _atomic_write_text(path: Path, text: str, *, label: str) -> None:
    """Atomically and symlink-safely write UTF-8 text with 0o644 permissions."""
    with open_for_write_non_pfh(
        path,
        label=label,
        encoding="utf-8",
        file_mode=0o644,
        dir_mode=0o755,
    ) as fh:
        fh.write(text)


def _deterministic_hex(seed: int, tag: str, idx: int) -> str:
    return hashlib.sha256(f"{seed}:{tag}:{idx}".encode("utf-8")).hexdigest()


def _build_cve_pool(count: int) -> List[str]:
    pool_size = max(12, min(max(40, count // 10), 600))
    cves: List[str] = [
        "CVE-2021-44228",
        "CVE-2024-3094",
        "CVE-2023-44487",
        "CVE-2024-21626",
        "CVE-2023-38545",
        "CVE-2024-6387",
    ]
    idx = 0
    while len(cves) < pool_size:
        year = 2020 + (idx % 6)
        num = 10000 + idx
        cand = f"CVE-{year}-{num}"
        if cand not in cves:
            cves.append(cand)
        idx += 1
    return cves


def _make_bench_ctx(
    work_dir: Path,
    db: Optional[VppDatabase],
    run_id: str,
    profile: str = "bod-26-04",
) -> RunContext:
    cache_dir = work_dir / "cache"
    nvd_dir = cache_dir / "nvd"
    cache_dir.mkdir(parents=True, exist_ok=True)
    nvd_dir.mkdir(parents=True, exist_ok=True)

    logger = LoggerWrapper(log_file=str(work_dir / "bench.log"), log_level="ERROR")
    pfh = PermFileHandler(
        logger,
        root_dir=work_dir,
        allowed_roots=[work_dir],
        enforce_roots_on_read=False,
        enforce_roots_on_write=True,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
    )
    paths = dc_replace(
        AppPaths.resolve(portable=True),
        cache_dir=cache_dir,
        nvd_feeds_dir=nvd_dir,
        log_dir=work_dir,
        output_dir=work_dir,
    )
    specs = {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
    }
    policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 24, "kev": 24, "exploit_db": 24})
    fc = FeedCacheManager(
        cache_dir=cache_dir,
        pfh=pfh,
        logger=logger,
        specs=specs,
        policy=policy,
        nvd_feeds_dir=nvd_dir,
    )
    nvd_cache = NVDFeedCache(
        RunContext(
            paths=paths,
            pfh=pfh,
            logger=logger,
            services=Services(feed_cache=fc, global_config={"feed_cache": {"feeds": {"nvd": {"enabled": True}}}}),
        )
    )
    ledger = LedgerService()
    services = Services(
        feed_cache=fc,
        nvd_cache=nvd_cache,
        ledger=ledger,
        global_config={"feed_cache": {"feeds": {"nvd": {"enabled": True}}}},
        db=db,
        run_id=run_id,
    )
    ctx = RunContext(
        paths=paths,
        pfh=pfh,
        logger=logger,
        services=services,
        db=db,
        run_id=run_id,
    )
    object.__setattr__(ctx, "profile", profile)
    return ctx


def _write_offline_intel_snapshots(
    intel_dir: Path,
    cves: Sequence[str],
    rng: random.Random,
    *,
    kev_cves: Set[str],
) -> Dict[str, Path]:
    intel_dir.mkdir(parents=True, exist_ok=True)

    epss_path = intel_dir / "epss_v5.csv"
    epss_lines = [
        "#model_version:v2025.03.14,score_date:2026-11-24T00:00:00+0000\n",
        "cve,epss,percentile\n",
    ]
    for i, cve in enumerate(cves):
        if cve in kev_cves:
            epss, pct = 0.96200, 0.99800
        elif i % 8 == 0:
            epss = round(rng.uniform(0.15, 0.65), 5)
            pct = round(rng.uniform(0.92, 0.99), 5)
        else:
            epss = round(rng.uniform(0.002, 0.045), 5)
            pct = round(rng.uniform(0.10, 0.78), 5)
        epss_lines.append(f"{cve},{epss:.5f},{pct:.5f}\n")
    epss_path.write_text("".join(epss_lines), encoding="utf-8")

    kev_vulns = [
        {
            "cveID": cve,
            "vulnerabilityName": f"Synthetic KEV Advisory for {cve}",
            "dateAdded": "2025-03-15",
            "dueDate": "2025-04-05",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Apply vendor security update.",
        }
        for cve in sorted(kev_cves)
    ]
    kev_path = intel_dir / "kev.json"
    kev_path.write_text(
        json.dumps({"catalogVersion": "2026.11.24", "vulnerabilities": kev_vulns}, allow_nan=False),
        encoding="utf-8",
    )

    edb_path = intel_dir / "exploitdb.csv"
    edb_lines = ["id,file,description,date_published,author,type,platform,port,date_updated,verified,codes\n"]
    for i, cve in enumerate(cves):
        if cve in kev_cves or i % 10 == 0:
            edb_lines.append(
                f"{51000 + i},exploits/linux/remote/{51000 + i}.py,\"PoC for {cve}\","
                f"2025-02-01,researcher,remote,linux,443,2025-02-02,1,{cve}\n"
            )
    edb_path.write_text("".join(edb_lines), encoding="utf-8")

    nvd_vulns = []
    for i, cve in enumerate(cves):
        is_high = cve in kev_cves or (i % 3 == 0)
        score = 9.8 if cve in kev_cves else (8.1 if is_high else 5.3)
        vec = (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
            if cve in kev_cves
            else (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
                if is_high
                else "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
            )
        )
        nvd_vulns.append(
            {
                "cve": {
                    "id": cve,
                    "published": "2025-01-10T00:00:00.000",
                    "lastModified": "2026-01-10T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": f"Synthetic NVD record for {cve}."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "source": "nvd@nist.gov",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": vec,
                                    "baseScore": score,
                                },
                            }
                        ]
                    },
                }
            }
        )
    nvd_path = intel_dir / "nvdcve-2.0-bench.json.gz"
    nvd_payload = json.dumps(
        {
            "resultsPerPage": len(nvd_vulns),
            "startIndex": 0,
            "totalResults": len(nvd_vulns),
            "format": "NVD_CVE",
            "version": "2.0",
            "timestamp": "2026-11-24T00:00:00.000",
            "vulnerabilities": nvd_vulns,
        },
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    with gzip.open(nvd_path, "wb", compresslevel=1) as gfh:
        gfh.write(nvd_payload)

    return {
        "epss": epss_path,
        "kev": kev_path,
        "exploitdb": edb_path,
        "nvd": nvd_path,
    }


def _hydrate_enrichment(
    ctx: RunContext,
    db: VppDatabase,
    run_id: str,
    intel_paths: Mapping[str, Path],
) -> None:
    matched_cves = {
        str(row[0])
        for row in db.execute(
            "SELECT DISTINCT cve_id FROM finding_cves WHERE run_id = ?",
            [run_id],
        ).fetchall()
        if row[0]
    }
    epss_data = load_epss(
        ctx,
        path_url=str(intel_paths["epss"]),
        force_refresh=False,
        allow_regen=True,
        target_cves=matched_cves,
    )
    kev_data = load_kev(
        ctx,
        str(intel_paths["kev"]),
        force_refresh=False,
        allow_regen=True,
    )
    exploit_data = load_exploit_data(
        ctx,
        source=str(intel_paths["exploitdb"]),
        force_refresh=False,
        allow_regen=True,
    )
    nvd_cache = ctx.services.nvd_cache
    if nvd_cache is not None and matched_cves:
        nvd_cache.target_cves = set(matched_cves)
        nvd_cache._parse_feed(str(intel_paths["nvd"]))

    populate_enrichment_snapshots(
        db,
        run_id,
        ctx,
        {
            "nvd_cache": nvd_cache,
            "epss_data": epss_data,
            "kev_data": kev_data,
            "exploit_data": exploit_data,
        },
        target_cves=matched_cves,
    )


# ---------------------------------------------------------------------------
# Synthetic Finding Format Generators (Section 1 & Section 2)
# ---------------------------------------------------------------------------


def _build_section1_hosts() -> List[_SynthHost]:
    hosts: List[_SynthHost] = []
    for idx in range(24):
        ip = f"198.51.100.{10 + idx}"
        hostname = f"svc-{idx:02d}.example.invalid"
        port = 443 if idx % 2 == 0 else 8443
        hosts.append(
            _SynthHost(
                asset_id=f"bench-host-{idx:02d}",
                ip=ip,
                hostname=hostname,
                uri=f"https://{hostname}:{port}",
                image=f"ghcr.io/example-org/svc-{idx:02d}:1.0.0",
                os_name="Ubuntu 24.04 LTS" if idx % 2 == 0 else "Debian 12",
                port=port,
                internet_facing=(idx % 3 == 0),
                criticality="critical" if idx % 3 == 0 else ("high" if idx % 2 == 0 else "medium"),
            )
        )
    return hosts


def _build_section1_cloud_resources() -> List[_CloudResourceSpec]:
    specs: List[_CloudResourceSpec] = []
    for idx in range(8):
        aws_inst = f"i-0a1b2c3d4e5f{idx:05d}"
        aws_arn = f"arn:aws:ec2:us-east-1:123456789012:instance/{aws_inst}"
        aws_ip = f"203.0.113.{10 + idx}"
        aws_host = f"aws-node-{idx:02d}.example.invalid"
        specs.append(
            _CloudResourceSpec(
                asset_id=f"bench-aws-{idx:02d}",
                provider="AWS",
                account_id="123456789012",
                region="us-east-1",
                resource_uid=aws_arn,
                resource_type="AWS::EC2::Instance",
                ip=aws_ip,
                hostname=aws_host,
                uri=f"https://{aws_host}:443",
                image=f"ghcr.io/example-org/aws-node-{idx:02d}:1.0.0",
                tags=(("aws_instance_id", aws_inst),),
                aliases=(aws_ip, aws_host, aws_arn, aws_inst),
                internet_facing=True,
                criticality="critical",
            )
        )

        gcp_name = f"gcp-node-{idx:02d}"
        gcp_uid = f"//compute.googleapis.com/projects/example-prod-01/zones/us-central1-a/instances/{gcp_name}"
        gcp_ip = f"203.0.113.{30 + idx}"
        gcp_host = f"{gcp_name}.example.invalid"
        specs.append(
            _CloudResourceSpec(
                asset_id=f"bench-gcp-{idx:02d}",
                provider="GCP",
                account_id="example-prod-01",
                region="us-central1-a",
                resource_uid=gcp_uid,
                resource_type="GCP::Compute::Instance",
                ip=gcp_ip,
                hostname=gcp_host,
                uri=f"https://{gcp_host}:443",
                image=f"ghcr.io/example-org/{gcp_name}:1.0.0",
                tags=(("gcp_id", gcp_name), ("gcp_zone", "us-central1-a")),
                aliases=(gcp_ip, gcp_host, gcp_uid),
                internet_facing=True,
                criticality="high",
            )
        )

        az_name = f"azure-node-{idx:02d}"
        az_rg = f"rg-bench-{idx:02d}"
        az_uid = (
            f"/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/{az_rg}"
            f"/providers/Microsoft.Compute/virtualMachines/{az_name}"
        )
        az_ip = f"203.0.113.{50 + idx}"
        az_host = f"{az_name}.example.invalid"
        specs.append(
            _CloudResourceSpec(
                asset_id=f"bench-azure-{idx:02d}",
                provider="Azure",
                account_id="00000000-0000-4000-8000-000000000001",
                region="eastus",
                resource_uid=az_uid,
                resource_type="Azure::Compute::VirtualMachine",
                ip=az_ip,
                hostname=az_host,
                uri=f"https://{az_host}:443",
                image=f"ghcr.io/example-org/{az_name}:1.0.0",
                tags=(("azure_vm_id", az_name), ("azure_resource_group", az_rg)),
                aliases=(az_ip, az_host, az_uid),
                internet_facing=True,
                criticality="high",
            )
        )
    return specs


def _write_section1_assets_yaml(
    out_path: Path,
    hosts: Sequence[_SynthHost],
    clouds: Sequence[_CloudResourceSpec],
) -> None:
    lines: List[str] = [
        "version: v2",
        "defaults:",
        "  criticality: medium",
        "  internet_facing: false",
        "  owner: platform-sec",
        "rules:",
    ]
    for h in hosts:
        lines.extend(
            [
                f"  - id: rule-{h.asset_id}",
                f"    asset_id: {h.asset_id}",
                "    aliases:",
                f"      - {h.ip}",
                f"      - {h.hostname}",
                f"      - {h.uri}",
                f"      - {h.image}",
                f"    internet_facing: {str(h.internet_facing).lower()}",
                f"    criticality: {h.criticality}",
                "    owner: platform-sec",
                "    env:",
                "      - prod",
            ]
        )
    for c in clouds:
        lines.extend(
            [
                f"  - id: rule-{c.asset_id}",
                f"    asset_id: {c.asset_id}",
                "    aliases:",
            ]
        )
        for alias in c.aliases:
            lines.append(f"      - \"{alias}\"")
        lines.extend(
            [
                f"    internet_facing: {str(c.internet_facing).lower()}",
                f"    criticality: {c.criticality}",
                "    owner: cloud-sec",
                "    env:",
                "      - prod",
                "    tags:",
            ]
        )
        for tk, tv in c.tags:
            lines.append(f"      {tk}: \"{tv}\"")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_nessus_xml_file(
    out_path: Path,
    records: Sequence[Tuple[_SynthHost, str, str, int]],
) -> None:
    by_host: Dict[str, List[Tuple[_SynthHost, str, str, int]]] = {}
    for item in records:
        by_host.setdefault(item[0].ip, []).append(item)

    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        fh.write('<NessusClientData_v2>\n  <Report name="vpp-bench-nessus-xml">\n')
        for host_items in by_host.values():
            h = host_items[0][0]
            fh.write(
                f'    <ReportHost name="{xml_escape(h.ip)}">\n'
                f"      <HostProperties>\n"
                f'        <tag name="host-ip">{xml_escape(h.ip)}</tag>\n'
                f'        <tag name="host-fqdn">{xml_escape(h.hostname)}</tag>\n'
                f'        <tag name="operating-system">{xml_escape(h.os_name)}</tag>\n'
                f'        <tag name="Credentialed_Scan">true</tag>\n'
                f"      </HostProperties>\n"
            )
            buf: List[str] = []
            for _, cve, cwe, idx in host_items:
                sev_name, nessus_sev, _, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
                pid = 100000 + (idx % 9000)
                desc = _DESCRIPTIONS[idx % len(_DESCRIPTIONS)]
                buf.append(
                    f'      <ReportItem port="{h.port}" svc_name="https" protocol="tcp" '
                    f'severity="{nessus_sev}" pluginID="{pid}" '
                    f'pluginName="{xml_escape(f"Nessus {sev_name} Finding {cve}")}" '
                    f'pluginFamily="Web Servers">\n'
                    f"        <cve>{xml_escape(cve)}</cve>\n"
                    f"        <cwe>{xml_escape(cwe)}</cwe>\n"
                    f"        <cvss3_base_score>{cvss:.1f}</cvss3_base_score>\n"
                    f"        <cvss3_vector>{xml_escape(vec)}</cvss3_vector>\n"
                    f"        <description>{xml_escape(desc)}</description>\n"
                    f"        <solution>Apply vendor security patch for {xml_escape(cve)}.</solution>\n"
                    f"        <plugin_output>Verified vulnerable package for {xml_escape(cve)} on port {h.port}.</plugin_output>\n"
                    f"      </ReportItem>\n"
                )
                if len(buf) >= 1000:
                    fh.write("".join(buf))
                    buf.clear()
            if buf:
                fh.write("".join(buf))
            fh.write("    </ReportHost>\n")
        fh.write("  </Report>\n</NessusClientData_v2>\n")


def _write_nessus_csv_file(
    out_path: Path,
    records: Sequence[Tuple[str, str, int, str, str, int]],
) -> None:
    with out_path.open("w", encoding="utf-8", newline="", buffering=1024 * 1024) as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "IP",
                "DNS Name",
                "Plugin ID",
                "Plugin Name",
                "Risk",
                "CVE",
                "CWE",
                "CVSS v3.1 Base Score",
                "CVSS v3.1 Vector",
                "Port",
                "Protocol",
                "Description",
                "Solution",
                "Plugin Output",
                "Credentialed",
            ]
        )
        for ip, hostname, port, cve, cwe, idx in records:
            sev_name, _, _, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
            writer.writerow(
                [
                    ip,
                    hostname,
                    str(200000 + (idx % 9000)),
                    f"Nessus CSV {sev_name} Check ({cve})",
                    sev_name,
                    cve,
                    cwe,
                    f"{cvss:.1f}",
                    vec,
                    str(port),
                    "tcp",
                    _DESCRIPTIONS[idx % len(_DESCRIPTIONS)],
                    f"Apply vendor patch for {cve}.",
                    f"Credentialed checks : yes | Detected {cve} on {hostname}:{port}.",
                    "Yes",
                ]
            )


def _write_openvas_xml_file(
    out_path: Path,
    records: Sequence[Tuple[str, str, int, str, str, int]],
) -> None:
    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        fh.write('<report id="vpp-bench-openvas">\n')
        fh.write("  <creation_time>2026-11-24T12:00:00Z</creation_time>\n")
        fh.write("  <results>\n")
        buf: List[str] = []
        for ip, hostname, port, cve, cwe, idx in records:
            sev_name, _, _, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
            oid = f"1.3.6.1.4.1.25623.1.0.{100000 + (idx % 9000)}"
            desc = _DESCRIPTIONS[idx % len(_DESCRIPTIONS)]
            buf.append(
                f'    <result id="ov-{idx}">\n'
                f"      <name>{xml_escape(f'OpenVAS {sev_name} Finding {cve}')}</name>\n"
                f"      <host>{xml_escape(ip)}<hostname>{xml_escape(hostname)}</hostname></host>\n"
                f"      <port>{port}/tcp</port>\n"
                f'      <nvt oid="{oid}">\n'
                f"        <name>{xml_escape(f'OpenVAS {sev_name} Finding {cve}')}</name>\n"
                f"        <family>Web application abuses</family>\n"
                f"        <cvss_base>{cvss:.1f}</cvss_base>\n"
                f"        <tags>{xml_escape(f'cvss_base_vector={vec}|summary=OpenVAS confirmed {cve}|qod_type=package')}</tags>\n"
                f'        <refs><ref type="cve" id="{xml_escape(cve)}"/></refs>\n'
                f"      </nvt>\n"
                f"      <threat>{xml_escape(sev_name)}</threat>\n"
                f"      <severity>{cvss:.1f}</severity>\n"
                f"      <qod><value>95</value><type>package</type></qod>\n"
                f"      <description>{xml_escape(desc)} ({xml_escape(cwe)}).</description>\n"
                f"    </result>\n"
            )
            if len(buf) >= 1000:
                fh.write("".join(buf))
                buf.clear()
        if buf:
            fh.write("".join(buf))
        fh.write("  </results>\n</report>\n")


def _write_qualys_xml_file(
    out_path: Path,
    records: Sequence[Tuple[_SynthHost, str, str, int]],
) -> None:
    by_host: Dict[str, List[Tuple[_SynthHost, str, str, int]]] = {}
    for item in records:
        by_host.setdefault(item[0].ip, []).append(item)

    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        fh.write('<SCAN id="vpp-bench-qualys-xml" title="Synthetic Qualys VMDR Scan">\n')
        fh.write("  <SCAN_DATETIME>2026-11-24T12:00:00Z</SCAN_DATETIME>\n")
        for host_items in by_host.values():
            h = host_items[0][0]
            fh.write(
                "  <ASSET>\n"
                f"    <IP>{xml_escape(h.ip)}</IP>\n"
                f"    <FQDN>{xml_escape(h.hostname)}</FQDN>\n"
                f"    <OS>{xml_escape(h.os_name)}</OS>\n"
                "    <AUTHENTICATION>yes</AUTHENTICATION>\n"
            )
            buf: List[str] = []
            for _, cve, cwe, idx in host_items:
                sev_name, _, q_sev, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
                qid = 380000 + (idx % 5000)
                desc = _DESCRIPTIONS[idx % len(_DESCRIPTIONS)]
                buf.append(
                    "    <VULN>\n"
                    f"      <QID>{qid}</QID>\n"
                    f"      <TITLE>{xml_escape(f'Qualys {sev_name} Detection {cve}')}</TITLE>\n"
                    f"      <SEVERITY>{q_sev}</SEVERITY>\n"
                    f"      <CVSS3_1_BASE>{cvss:.1f}</CVSS3_1_BASE>\n"
                    f"      <CVSS3_1_VECTOR>{xml_escape(vec)}</CVSS3_1_VECTOR>\n"
                    f"      <CVE_ID>{xml_escape(cve)}</CVE_ID>\n"
                    f"      <CWE_ID>{xml_escape(cwe)}</CWE_ID>\n"
                    f"      <PORT>{h.port}</PORT>\n"
                    "      <PROTOCOL>tcp</PROTOCOL>\n"
                    f"      <DESCRIPTION>{xml_escape(desc)}</DESCRIPTION>\n"
                    f"      <SOLUTION>Install vendor security update for {xml_escape(cve)}.</SOLUTION>\n"
                    f"      <RESULTS>Authenticated check confirmed {xml_escape(cve)} on port {h.port}.</RESULTS>\n"
                    "    </VULN>\n"
                )
                if len(buf) >= 1000:
                    fh.write("".join(buf))
                    buf.clear()
            if buf:
                fh.write("".join(buf))
            fh.write("  </ASSET>\n")
        fh.write("</SCAN>\n")


def _write_qualys_csv_file(
    out_path: Path,
    records: Sequence[Tuple[_SynthHost, str, str, int]],
) -> None:
    with out_path.open("w", encoding="utf-8", newline="", buffering=1024 * 1024) as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "IP",
                "DNS",
                "QID",
                "Title",
                "Severity",
                "CVE",
                "CWE",
                "CVSS3.1 Base",
                "CVSS3.1 Vector",
                "Port",
                "Protocol",
                "Description",
                "Solution",
                "Results",
                "Authenticated",
            ]
        )
        for h, cve, cwe, idx in records:
            sev_name, _, q_sev, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
            writer.writerow(
                [
                    h.ip,
                    h.hostname,
                    str(390000 + (idx % 5000)),
                    f"Qualys CSV {sev_name} Detection ({cve})",
                    str(q_sev),
                    cve,
                    cwe,
                    f"{cvss:.1f}",
                    vec,
                    str(h.port),
                    "tcp",
                    _DESCRIPTIONS[idx % len(_DESCRIPTIONS)],
                    f"Install vendor security update for {cve}.",
                    f"Authenticated check verified {cve} on {h.hostname}:{h.port}.",
                    "Yes",
                ]
            )


def _write_nmap_xml_findings_file(
    out_path: Path,
    records: Sequence[Tuple[_SynthHost, str, str, int]],
) -> None:
    """
    Emit Nmap XML with 1 open <port> per finding and self-closing <script .../> NSE
    evidence (guaranteed 1:1 record extraction by NmapXMLParser with zero closing script tags).
    """
    by_host: Dict[str, List[Tuple[_SynthHost, str, str, int]]] = {}
    for item in records:
        by_host.setdefault(item[0].ip, []).append(item)

    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        fh.write('<nmaprun scanner="nmap" args="nmap -sV --script vuln" start="1763201400" version="7.95">\n')
        for host_items in by_host.values():
            h = host_items[0][0]
            fh.write(
                '  <host starttime="1763201401" endtime="1763201410">\n'
                '    <status state="up" reason="syn-ack"/>\n'
                f'    <address addr="{xml_escape(h.ip)}" addrtype="ipv4"/>\n'
                f'    <hostnames><hostname name="{xml_escape(h.hostname)}" type="PTR"/></hostnames>\n'
                "    <ports>\n"
            )
            buf: List[str] = []
            for local_i, (_, cve, cwe, idx) in enumerate(host_items):
                port_num = 1001 + (local_i % 60000)
                script_id = f"http-vuln-check-{idx % 120}"
                script_out = f"State: VULNERABLE: {cve} ({cwe}) confirmed on port {port_num}"
                buf.append(
                    f'      <port protocol="tcp" portid="{port_num}">'
                    '<state state="open" reason="syn-ack"/>'
                    '<service name="https" product="nginx" version="1.24.0"/>'
                    f'<script id="{xml_escape(script_id)}" output="{xml_escape(script_out)}"/>'
                    "</port>\n"
                )
                if len(buf) >= 1000:
                    fh.write("".join(buf))
                    buf.clear()
            if buf:
                fh.write("".join(buf))
            fh.write("    </ports>\n  </host>\n")
        fh.write("</nmaprun>\n")


def _write_sarif_210_file(
    out_path: Path,
    count: int,
    hosts: Sequence[_SynthHost],
    cves: Sequence[str],
    *,
    force_trivy_only: bool = False,
) -> None:
    """
    Emit a streaming-friendly OASIS SARIF 2.1.0 file with Trivy, Grype, and Semgrep
    runs (or Trivy+Grype CVE-bearing runs when fusing across scanners in Section 2).
    """
    if force_trivy_only:
        run_allocations: List[Tuple[str, int]] = [("Trivy", count)]
    else:
        n_trivy = count // 3 + (1 if count % 3 >= 1 else 0)
        n_grype = count // 3 + (1 if count % 3 >= 2 else 0)
        n_semgrep = count // 3
        run_allocations = [
            (tool_name, run_cnt)
            for tool_name, run_cnt in (("Trivy", n_trivy), ("grype", n_grype), ("Semgrep", n_semgrep))
            if run_cnt > 0
        ]

    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        fh.write(
            '{"$schema":"https://json.schemastore.org/sarif-2.1.0.json",'
            '"version":"2.1.0","runs":['
        )
        global_idx = 0
        for run_idx, (tool_name, run_cnt) in enumerate(run_allocations):
            if run_idx > 0:
                fh.write(",")
            is_sast = tool_name == "Semgrep"
            if is_sast:
                rules_json = [
                    {
                        "id": rid,
                        "name": rid,
                        "shortDescription": {"text": rname},
                        "properties": {"tags": ["security", cwe], "security-severity": sev_s},
                    }
                    for rid, rname, _, cwe, sev_s in _SAST_RULES
                ]
            else:
                rules_json = [
                    {
                        "id": cve,
                        "name": cve,
                        "shortDescription": {"text": f"{tool_name} vulnerability {cve}"},
                        "properties": {
                            "tags": ["vulnerability", "security", cve],
                            "security-severity": "9.1" if c_i % 3 == 0 else "7.5",
                        },
                    }
                    for c_i, cve in enumerate(cves)
                ]

            default_img = hosts[0].image
            prop_key = "repository" if is_sast else "imageName"
            run_head = (
                '{"tool":{"driver":{"name":'
                + json.dumps(tool_name)
                + ',"version":"0.58.0","rules":'
                + json.dumps(rules_json, separators=(",", ":"), allow_nan=False)
                + '}},"properties":{'
                + json.dumps(prop_key)
                + ":"
                + json.dumps(default_img)
                + '},"results":['
            )
            fh.write(run_head)
            buf: List[str] = []
            for j in range(run_cnt):
                h = hosts[global_idx % len(hosts)]
                if is_sast:
                    rid, rname, level, cwe, sev_s = _SAST_RULES[global_idx % len(_SAST_RULES)]
                    res_obj = {
                        "ruleId": rid,
                        "ruleIndex": global_idx % len(_SAST_RULES),
                        "level": level,
                        "message": {"text": f"{rname} ({cwe}) in handler_{global_idx % 120}.py"},
                        "properties": {
                            "repository": h.image,
                            "cwe": cwe,
                            "security-severity": sev_s,
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f"src/api/handler_{global_idx % 120}.py"},
                                    "region": {"startLine": 10 + (j % 300)},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": f"sast-{run_idx}-{j}"},
                    }
                else:
                    cve_idx = (j // len(hosts)) % len(cves) if force_trivy_only else (global_idx % len(cves))
                    cve = cves[cve_idx]
                    cwe = _CWE_POOL[global_idx % len(_CWE_POOL)]
                    pkg_type = "pypi" if tool_name == "Trivy" else "npm"
                    purl = f"pkg:{pkg_type}/component-{global_idx % 40}@1.{global_idx % 6}.0"
                    res_obj = {
                        "ruleId": cve,
                        "ruleIndex": cve_idx,
                        "level": "error" if (global_idx % 2 == 0) else "warning",
                        "message": {
                            "text": f"Package {purl} is affected by {cve} ({cwe})."
                        },
                        "properties": {
                            "imageName": h.image,
                            "purl": purl,
                            "cve": cve,
                            "cwe": cwe,
                            "security-severity": "9.1" if (global_idx % 3 == 0) else "7.5",
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "requirements.txt" if pkg_type == "pypi" else "package-lock.json"
                                    },
                                    "region": {"startLine": 1 + (j % 200)},
                                }
                            }
                        ],
                    }
                prefix = "," if j > 0 else ""
                buf.append(prefix + json.dumps(res_obj, separators=(",", ":"), allow_nan=False))
                global_idx += 1
                if len(buf) >= 1000:
                    fh.write("".join(buf))
                    buf.clear()
            if buf:
                fh.write("".join(buf))
            fh.write("]}")
        fh.write("]}\n")


def _write_nuclei_jsonl_file(
    out_path: Path,
    records: Sequence[Tuple[_SynthHost, str, str, int]],
) -> None:
    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        buf: List[str] = []
        for h, cve, cwe, idx in records:
            _, tpl_name, sev, tags, _ = _NUCLEI_TEMPLATES[idx % len(_NUCLEI_TEMPLATES)]
            _, _, _, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
            row = {
                "template-id": cve,
                "info": {
                    "name": f"{tpl_name} ({cve})",
                    "severity": sev,
                    "description": _DESCRIPTIONS[idx % len(_DESCRIPTIONS)],
                    "tags": list(tags),
                    "classification": {
                        "cve-id": [cve],
                        "cwe-id": [cwe],
                        "cvss-score": cvss,
                        "cvss-metrics": vec,
                    },
                },
                "type": "http",
                "scheme": "https",
                "host": h.uri,
                "ip": h.ip,
                "port": str(h.port),
                "matched-at": f"{h.uri}/v{(idx % 4) + 1}/probe/{idx % 200}",
                "matcher-name": "status-and-body",
            }
            buf.append(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
            if len(buf) >= 1000:
                fh.write("".join(buf))
                buf.clear()
        if buf:
            fh.write("".join(buf))


def _make_ocsf_2002_event(
    *,
    uid: str,
    cve: str,
    cwe: str,
    cvss: float,
    vec: str,
    severity_id: int,
    provider: str,
    account_id: str,
    region: str,
    resource_uid: str,
    resource_type: str,
    ip: Optional[str],
    hostname: Optional[str],
    entropy_hex: str,
) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "uid": resource_uid,
        "type": resource_type,
        "region": region,
    }
    if ip is not None:
        res["ip"] = ip
    if hostname is not None:
        res["name"] = hostname
    return {
        "class_uid": 2002,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": severity_id,
        "status_id": 1,
        "time_dt": "2026-11-24T12:00:00Z",
        "metadata": {
            "version": "1.4.0",
            "product": {"name": "Cloud Security Inspector", "vendor_name": provider},
        },
        "cloud": {
            "provider": provider,
            "region": region,
            "account": {"uid": account_id},
        },
        "finding_info": {
            "uid": uid,
            "title": f"{cve} detected on {resource_type}",
            "desc": f"Cloud vulnerability {cve} ({cwe}) evidence digest {entropy_hex}.",
            "types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
        },
        "resources": [res],
        "vulnerabilities": [
            {
                "desc": f"Confirmed {cve} ({cwe}) trace {entropy_hex[:24]}.",
                "is_exploit_available": severity_id >= 5,
                "remediation": {"desc": f"Upgrade affected package to remediate {cve}."},
                "cve": {
                    "uid": cve,
                    "cwes": [{"uid": cwe}],
                    "cvss": [
                        {
                            "version": "3.1",
                            "base_score": cvss,
                            "vector_string": vec,
                        }
                    ],
                },
            }
        ],
    }


def _make_ocsf_2003_event(
    *,
    uid: str,
    control: str,
    provider: str,
    account_id: str,
    region: str,
    resource_uid: str,
    resource_type: str,
    ip: Optional[str],
    hostname: Optional[str],
    entropy_hex: str,
) -> Dict[str, Any]:
    res: Dict[str, Any] = {
        "uid": resource_uid,
        "type": resource_type,
        "region": region,
    }
    if ip is not None:
        res["ip"] = ip
    if hostname is not None:
        res["name"] = hostname
    return {
        "class_uid": 2003,
        "category_uid": 2,
        "activity_id": 1,
        "severity_id": 4,
        "status_id": 1,
        "time_dt": "2026-11-24T12:05:00Z",
        "metadata": {
            "version": "1.4.0",
            "product": {"name": "Cloud Posture Hub", "vendor_name": provider},
        },
        "cloud": {
            "provider": provider,
            "region": region,
            "account": {"uid": account_id},
        },
        "finding_info": {
            "uid": uid,
            "title": f"Compliance control {control} failed on {resource_type}",
            "desc": f"Control {control} non-compliant posture digest {entropy_hex}.",
            "types": ["Compliance/Cloud Foundational Security Best Practices"],
        },
        "compliance": {
            "control": control,
            "standards": ["CIS Cloud Foundations Benchmark 3.0"],
            "requirements": ["Restrict public management plane exposure"],
            "status": "Fail",
            "status_id": 3,
        },
        "resources": [res],
    }


def _write_ocsf_2002_json_array(
    out_path: Path,
    count: int,
    clouds: Sequence[_CloudResourceSpec],
    cves: Sequence[str],
    seed: int,
) -> None:
    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
        fh.write("[\n")
        buf: List[str] = []
        for idx in range(count):
            c = clouds[idx % len(clouds)]
            cve = cves[idx % len(cves)]
            cwe = _CWE_POOL[idx % len(_CWE_POOL)]
            _, _, q_sev, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
            ent = _deterministic_hex(seed, "ocsf2002", idx)
            ev = _make_ocsf_2002_event(
                uid=f"ocsf-2002-{idx:06d}-{ent[:12]}",
                cve=cve,
                cwe=cwe,
                cvss=cvss,
                vec=vec,
                severity_id=q_sev,
                provider=c.provider,
                account_id=c.account_id,
                region=c.region,
                resource_uid=c.resource_uid,
                resource_type=c.resource_type,
                ip=None,
                hostname=None,
                entropy_hex=ent,
            )
            prefix = ",\n" if idx > 0 else ""
            buf.append(prefix + json.dumps(ev, separators=(",", ":"), allow_nan=False))
            if len(buf) >= 1000:
                fh.write("".join(buf))
                buf.clear()
        if buf:
            fh.write("".join(buf))
        fh.write("\n]\n")


def _write_ocsf_mixed_jsonl(
    out_path: Path,
    count: int,
    clouds: Sequence[_CloudResourceSpec],
    cves: Sequence[str],
    seed: int,
    *,
    gzip_compress: bool,
) -> None:
    """
    Emit mixed OCSF 2002 + 2003 JSONL (plain or .jsonl.gz).
    Uses deterministic per-row SHA-256 hex entropy + gzip compresslevel=1 so
    BoundedDecompressStream's 100x anti-zip-bomb ratio guard stays well within
    realistic production compression bounds (~6x-15x).
    """
    raw_fh: Any = (
        gzip.open(out_path, "wt", encoding="utf-8", compresslevel=1)
        if gzip_compress
        else out_path.open("w", encoding="utf-8", buffering=1024 * 1024)
    )
    with raw_fh as fh:
        buf: List[str] = []
        for idx in range(count):
            c = clouds[idx % len(clouds)]
            ent = _deterministic_hex(seed, "ocsfmix", idx)
            if idx % 3 == 2:
                ev = _make_ocsf_2003_event(
                    uid=f"ocsf-2003-{idx:06d}-{ent[:16]}",
                    control=f"CSPM.{(idx % 40) + 1:02d}",
                    provider=c.provider,
                    account_id=c.account_id,
                    region=c.region,
                    resource_uid=c.resource_uid,
                    resource_type=c.resource_type,
                    ip=None,
                    hostname=None,
                    entropy_hex=ent,
                )
            else:
                cve = cves[idx % len(cves)]
                cwe = _CWE_POOL[idx % len(_CWE_POOL)]
                _, _, q_sev, cvss, vec = _SEVERITY_LEVELS[idx % len(_SEVERITY_LEVELS)]
                ev = _make_ocsf_2002_event(
                    uid=f"ocsf-2002-{idx:06d}-{ent[:16]}",
                    cve=cve,
                    cwe=cwe,
                    cvss=cvss,
                    vec=vec,
                    severity_id=q_sev,
                    provider=c.provider,
                    account_id=c.account_id,
                    region=c.region,
                    resource_uid=c.resource_uid,
                    resource_type=c.resource_type,
                    ip=None,
                    hostname=None,
                    entropy_hex=ent,
                )
            buf.append(json.dumps(ev, separators=(",", ":"), allow_nan=False) + "\n")
            if len(buf) >= 1000:
                fh.write("".join(buf))
                buf.clear()
        if buf:
            fh.write("".join(buf))


# ---------------------------------------------------------------------------
# Section 1: All 9 Finding Formats (+ 3 OCSF Sub-Variants = 11 Streams)
# ---------------------------------------------------------------------------


def _benchmark_single_finding_stream(
    *,
    source_id: str,
    expected_format: str,
    filename: str,
    rows_per_source: int,
    batch_size: int,
    hosts: Sequence[_SynthHost],
    clouds: Sequence[_CloudResourceSpec],
    writer_fn: Callable[[Path], None],
) -> Dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"vpp_s1_{source_id}_"))
    db: Optional[VppDatabase] = None
    try:
        scan_path = tmp_dir / filename
        writer_fn(scan_path)
        input_bytes = int(scan_path.stat().st_size)

        assets_path = tmp_dir / "assets.yaml"
        _write_section1_assets_yaml(assets_path, hosts, clouds)

        db_path = tmp_dir / "stream.vpp.db"
        run_id = f"s1-{source_id}"
        db = VppDatabase(db_path)
        ctx = _make_bench_ctx(tmp_dir, db, run_id, profile="bod-26-04")
        matcher = AssetContextMatcher.from_file(assets_path, pfh=ctx.pfh)
        detector = SchemaDetector(PARSER_SPECS)

        gc.collect()
        rss_before = _current_rss_mib()

        t_det0 = time.perf_counter()
        det = detector.select(ctx, scan_path, allow_large=True)
        schema_detect_ms = (time.perf_counter() - t_det0) * 1000.0

        detected_format = str(det.parser_name)
        format_matched = detected_format == expected_format
        if not format_matched:
            raise RuntimeError(
                f"Section 1 format mismatch for {source_id}: expected {expected_format!r}, got {detected_format!r}."
            )

        parser = det.parser_cls(ctx, scan_path, allow_large=True)
        db.ensure_run(
            run_id,
            vpp_version=str(VPP_VERSION),
            profile="bod-26-04",
            input_files=[filename],
        )

        parse_sec_acc = 0.0

        def _timed_batches() -> Iterator[List[Dict[str, Any]]]:
            nonlocal parse_sec_acc
            it = iter(parser.iter_batches(batch_size=batch_size))
            while True:
                t_p0 = time.perf_counter()
                try:
                    batch = next(it)
                except StopIteration:
                    parse_sec_acc += time.perf_counter() - t_p0
                    break
                parse_sec_acc += time.perf_counter() - t_p0
                if batch:
                    yield batch

        t_total0 = time.perf_counter()
        ingest_stats = db.ingest_normalized_batches(
            run_id,
            _timed_batches(),
            asset_matcher=matcher,
        )
        total_ingest_sec = max(time.perf_counter() - t_total0, 1e-6)
        parse_normalize_sec = min(parse_sec_acc, total_ingest_sec)
        duckdb_ingest_sec = max(0.0, total_ingest_sec - parse_normalize_sec)

        rss_after = _current_rss_mib()
        rss_delta_mib = max(0.0, rss_after - rss_before)

        raw_ingested = int(ingest_stats["raw_findings_ingested"])
        unique_findings = int(ingest_stats["unique_findings_ingested"])
        extraction_completeness = float(raw_ingested) / float(max(rows_per_source, 1))
        if raw_ingested != rows_per_source or abs(extraction_completeness - 1.0) > 1e-9:
            raise RuntimeError(
                f"Section 1 extraction completeness failure for {source_id}: "
                f"expected={rows_per_source}, ingested={raw_ingested}."
            )

        corr_row = db.execute(
            "SELECT COUNT(*) FROM assets WHERE run_id = ? AND inventory_status = 'matched'",
            [run_id],
        ).fetchone()
        correlated_assets = int(corr_row[0] or 0) if corr_row else 0

        mode_rows = db.execute(
            "SELECT DISTINCT detection_mode FROM findings WHERE run_id = ? AND detection_mode IS NOT NULL",
            [run_id],
        ).fetchall()
        detection_modes_observed = sorted(str(r[0]) for r in mode_rows if r[0])

        rel_row = db.execute(
            "SELECT MIN(signal_reliability), MAX(signal_reliability) FROM findings WHERE run_id = ?",
            [run_id],
        ).fetchone()
        min_rel = float(rel_row[0]) if (rel_row and rel_row[0] is not None) else 0.0
        max_rel = float(rel_row[1]) if (rel_row and rel_row[1] is not None) else 0.0

        findings_per_sec = float(raw_ingested) / total_ingest_sec
        mib_per_sec = (float(input_bytes) / (1024.0 * 1024.0)) / total_ingest_sec

        return {
            "source_id": source_id,
            "detected_format": detected_format,
            "format_matched": True,
            "input_bytes": input_bytes,
            "raw_findings_expected": int(rows_per_source),
            "raw_findings_ingested": raw_ingested,
            "extraction_completeness": round(extraction_completeness, 6),
            "schema_detect_ms": round(schema_detect_ms, 3),
            "parse_normalize_sec": round(parse_normalize_sec, 4),
            "duckdb_ingest_sec": round(duckdb_ingest_sec, 4),
            "total_ingest_sec": round(total_ingest_sec, 4),
            "findings_per_sec": round(findings_per_sec, 2),
            "mib_per_sec": round(mib_per_sec, 3),
            "unique_findings": unique_findings,
            "correlated_assets": correlated_assets,
            "detection_modes_observed": detection_modes_observed,
            "signal_reliability_range": {
                "min": round(min_rel, 4),
                "max": round(max_rel, 4),
            },
            "rss_delta_mib": round(rss_delta_mib, 3),
        }
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_section1_finding_sources(
    *,
    rows_per_source: int,
    batch_size: int,
    seed: int,
) -> List[Dict[str, Any]]:
    hosts = _build_section1_hosts()
    clouds = _build_section1_cloud_resources()
    cves = _build_cve_pool(rows_per_source)

    host_records: List[Tuple[_SynthHost, str, str, int]] = [
        (
            hosts[idx % len(hosts)],
            cves[idx % len(cves)],
            _CWE_POOL[idx % len(_CWE_POOL)],
            idx,
        )
        for idx in range(rows_per_source)
    ]
    flat_records: List[Tuple[str, str, int, str, str, int]] = [
        (h.ip, h.hostname, h.port, cve, cwe, idx)
        for h, cve, cwe, idx in host_records
    ]

    stream_specs: List[Tuple[str, str, str, Callable[[Path], None]]] = [
        ("nessus-xml", "nessus-xml", "bench_nessus.nessus", lambda p: _write_nessus_xml_file(p, host_records)),
        ("nessus-csv", "nessus-csv", "bench_nessus.csv", lambda p: _write_nessus_csv_file(p, flat_records)),
        ("openvas-xml", "openvas-xml", "bench_openvas.xml", lambda p: _write_openvas_xml_file(p, flat_records)),
        ("qualys-xml", "qualys-xml", "bench_qualys.xml", lambda p: _write_qualys_xml_file(p, host_records)),
        ("qualys-csv", "qualys-csv", "bench_qualys.csv", lambda p: _write_qualys_csv_file(p, host_records)),
        ("nmap-xml", "nmap-xml", "bench_nmap.xml", lambda p: _write_nmap_xml_findings_file(p, host_records)),
        (
            "sarif-2.1.0",
            "sarif-2.1.0",
            "bench_multi.sarif",
            lambda p: _write_sarif_210_file(p, rows_per_source, hosts, cves, force_trivy_only=False),
        ),
        ("nuclei-jsonl", "nuclei-jsonl", "bench_nuclei.jsonl", lambda p: _write_nuclei_jsonl_file(p, host_records)),
        (
            "ocsf-2002-json",
            "ocsf",
            "bench_ocsf_2002.json",
            lambda p: _write_ocsf_2002_json_array(p, rows_per_source, clouds, cves, seed),
        ),
        (
            "ocsf-mixed-jsonl",
            "ocsf",
            "bench_ocsf_mixed.jsonl",
            lambda p: _write_ocsf_mixed_jsonl(p, rows_per_source, clouds, cves, seed, gzip_compress=False),
        ),
        (
            "ocsf-mixed-jsonl-gz",
            "ocsf",
            "bench_ocsf_mixed.jsonl.gz",
            lambda p: _write_ocsf_mixed_jsonl(p, rows_per_source, clouds, cves, seed, gzip_compress=True),
        ),
    ]

    results: List[Dict[str, Any]] = []
    for source_id, expected_fmt, fname, writer_fn in stream_specs:
        results.append(
            _benchmark_single_finding_stream(
                source_id=source_id,
                expected_format=expected_fmt,
                filename=fname,
                rows_per_source=rows_per_source,
                batch_size=batch_size,
                hosts=hosts,
                clouds=clouds,
                writer_fn=writer_fn,
            )
        )
    return results


# ---------------------------------------------------------------------------
# Section 2: Cross-Scanner + Cloud OCSF 9-Format Multi-Source Fusion
# ---------------------------------------------------------------------------


def run_section2_cross_scanner_fusion(
    *,
    rows_per_source: int,
    batch_size: int,
    seed: int,
) -> Dict[str, Any]:
    rng = random.Random(seed + 200)
    tmp_dir = Path(tempfile.mkdtemp(prefix="vpp_s2_fusion_"))
    db: Optional[VppDatabase] = None

    try:
        managed_hosts: List[_SynthHost] = [
            _SynthHost(
                asset_id="fusion-host-edge-01",
                ip="198.51.100.10",
                hostname="edge-01.example.invalid",
                uri="https://edge-01.example.invalid:443",
                image="ghcr.io/example-org/edge-01:1.0.0",
                os_name="Ubuntu 24.04 LTS",
                port=443,
                internet_facing=True,
                criticality="critical",
            ),
            _SynthHost(
                asset_id="fusion-host-api-02",
                ip="198.51.100.11",
                hostname="api-02.example.invalid",
                uri="https://api-02.example.invalid:443",
                image="ghcr.io/example-org/api-02:1.0.0",
                os_name="Ubuntu 24.04 LTS",
                port=443,
                internet_facing=True,
                criticality="high",
            ),
            _SynthHost(
                asset_id="fusion-host-worker-03",
                ip="198.51.100.12",
                hostname="worker-03.example.invalid",
                uri="https://worker-03.example.invalid:8443",
                image="ghcr.io/example-org/worker-03:1.0.0",
                os_name="Debian 12",
                port=8443,
                internet_facing=False,
                criticality="medium",
            ),
        ]

        cloud_specs: List[_CloudResourceSpec] = [
            _CloudResourceSpec(
                asset_id="cloud-aws-ec2-01",
                provider="AWS",
                account_id="123456789012",
                region="us-east-1",
                resource_uid="arn:aws:ec2:us-east-1:123456789012:instance/i-0f1e2d3c4b5a00001",
                resource_type="AWS::EC2::Instance",
                ip="203.0.113.10",
                hostname="aws-ec2-01.example.invalid",
                uri="https://aws-ec2-01.example.invalid:443",
                image="ghcr.io/example-org/aws-ec2-01:1.0.0",
                tags=(("aws_instance_id", "i-0f1e2d3c4b5a00001"),),
                aliases=(
                    "203.0.113.10",
                    "aws-ec2-01.example.invalid",
                    "https://aws-ec2-01.example.invalid:443",
                    "ghcr.io/example-org/aws-ec2-01:1.0.0",
                    "arn:aws:ec2:us-east-1:123456789012:instance/i-0f1e2d3c4b5a00001",
                    "i-0f1e2d3c4b5a00001",
                ),
                internet_facing=True,
                criticality="critical",
            ),
            _CloudResourceSpec(
                asset_id="cloud-gcp-vm-01",
                provider="GCP",
                account_id="example-prod-01",
                region="us-central1-a",
                resource_uid="//compute.googleapis.com/projects/example-prod-01/zones/us-central1-a/instances/gcp-vm-01",
                resource_type="GCP::Compute::Instance",
                ip="203.0.113.11",
                hostname="gcp-vm-01.example.invalid",
                uri="https://gcp-vm-01.example.invalid:443",
                image="ghcr.io/example-org/gcp-vm-01:1.0.0",
                tags=(("gcp_id", "gcp-vm-01"), ("gcp_zone", "us-central1-a")),
                aliases=(
                    "203.0.113.11",
                    "gcp-vm-01.example.invalid",
                    "https://gcp-vm-01.example.invalid:443",
                    "ghcr.io/example-org/gcp-vm-01:1.0.0",
                    "//compute.googleapis.com/projects/example-prod-01/zones/us-central1-a/instances/gcp-vm-01",
                ),
                internet_facing=True,
                criticality="critical",
            ),
            _CloudResourceSpec(
                asset_id="cloud-azure-vm-01",
                provider="Azure",
                account_id="00000000-0000-4000-8000-000000000001",
                region="eastus",
                resource_uid=(
                    "/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/rg-prod-01"
                    "/providers/Microsoft.Compute/virtualMachines/azure-vm-01"
                ),
                resource_type="Azure::Compute::VirtualMachine",
                ip="203.0.113.12",
                hostname="azure-vm-01.example.invalid",
                uri="https://azure-vm-01.example.invalid:443",
                image="ghcr.io/example-org/azure-vm-01:1.0.0",
                tags=(("azure_vm_id", "azure-vm-01"), ("azure_resource_group", "rg-prod-01")),
                aliases=(
                    "203.0.113.12",
                    "azure-vm-01.example.invalid",
                    "https://azure-vm-01.example.invalid:443",
                    "ghcr.io/example-org/azure-vm-01:1.0.0",
                    "/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/rg-prod-01"
                    "/providers/Microsoft.Compute/virtualMachines/azure-vm-01",
                ),
                internet_facing=True,
                criticality="high",
            ),
        ]

        cloud_as_hosts: List[_SynthHost] = [
            _SynthHost(
                asset_id=c.asset_id,
                ip=c.ip,
                hostname=c.hostname,
                uri=c.uri,
                image=c.image,
                os_name="Ubuntu 24.04 LTS",
                port=443,
                internet_facing=c.internet_facing,
                criticality=c.criticality,
            )
            for c in cloud_specs
        ]
        all_managed = managed_hosts + cloud_as_hosts

        n_shared_cves = max(6, min(rows_per_source // 10, 60))
        shared_cves = _build_cve_pool(n_shared_cves * 10)[:n_shared_cves]
        trap1_cve = "CVE-2023-29017"
        trap2_cve = "CVE-2023-29018"
        all_cves = list(dict.fromkeys([*shared_cves, trap1_cve, trap2_cve]))

        shared_records: List[Tuple[_SynthHost, str, str, int]] = []
        rec_i = 0
        for cve_idx, cve in enumerate(shared_cves):
            cwe = _CWE_POOL[cve_idx % len(_CWE_POOL)]
            for h in all_managed:
                shared_records.append((h, cve, cwe, rec_i))
                rec_i += 1

        # Assets YAML covers ONLY the 6 managed assets (NOT the 2 shadow/NAT traps).
        assets_path = tmp_dir / "assets.yaml"
        _write_section1_assets_yaml(assets_path, managed_hosts, cloud_specs)

        # Decisions YAML with exact asset_id (zero wildcards)
        decisions_path = tmp_dir / "decisions.yaml"
        decisions_path.write_text(
            "\n".join(
                [
                    "version: v2",
                    "decisions:",
                    "  - id: dec-fusion-worker-deferral",
                    "    asset_id: fusion-host-worker-03",
                    f"    cve_or_rule_id: \"{shared_cves[-1]}\"",
                    "    status: deferred",
                    "    rationale: \"Mitigated behind internal firewall pending scheduled maintenance window.\"",
                    "    owner: platform-sec",
                    "    created_at: \"2026-10-01\"",
                    "    expires_at: \"2027-06-01\"",
                    "    assumptions:",
                    "      in_kev: false",
                    "      max_epss: 0.25",
                    "      internet_facing: false",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        # Generate all 9 finding format files
        nessus_xml_path = tmp_dir / "fusion_nessus.nessus"
        _write_nessus_xml_file(nessus_xml_path, shared_records)

        # Trap 1 part A (shared NAT IP 192.0.2.40 + tenant-a.nat.example.invalid) in nessus-csv
        nessus_csv_rows: List[Tuple[str, str, int, str, str, int]] = [
            (h.ip, h.hostname, h.port, cve, cwe, idx)
            for h, cve, cwe, idx in shared_records
        ]
        nessus_csv_rows.append(
            ("192.0.2.40", "tenant-a.nat.example.invalid", 443, trap1_cve, "CWE-89", rec_i + 1)
        )
        nessus_csv_path = tmp_dir / "fusion_nessus.csv"
        _write_nessus_csv_file(nessus_csv_path, nessus_csv_rows)

        # Trap 1 part B (shared NAT IP 192.0.2.40 + tenant-b.nat.example.invalid) in openvas-xml
        openvas_rows: List[Tuple[str, str, int, str, str, int]] = [
            (h.ip, h.hostname, h.port, cve, cwe, idx)
            for h, cve, cwe, idx in shared_records
        ]
        openvas_rows.append(
            ("192.0.2.40", "tenant-b.nat.example.invalid", 443, trap1_cve, "CWE-89", rec_i + 2)
        )
        openvas_xml_path = tmp_dir / "fusion_openvas.xml"
        _write_openvas_xml_file(openvas_xml_path, openvas_rows)

        qualys_xml_path = tmp_dir / "fusion_qualys.xml"
        _write_qualys_xml_file(qualys_xml_path, shared_records)

        qualys_csv_path = tmp_dir / "fusion_qualys.csv"
        _write_qualys_csv_file(qualys_csv_path, shared_records)

        nmap_xml_path = tmp_dir / "fusion_nmap.xml"
        _write_nmap_xml_findings_file(nmap_xml_path, shared_records)

        sarif_path = tmp_dir / "fusion_trivy.sarif"
        _write_sarif_210_file(
            sarif_path,
            len(shared_records),
            all_managed,
            shared_cves,
            force_trivy_only=True,
        )

        nuclei_path = tmp_dir / "fusion_nuclei.jsonl"
        _write_nuclei_jsonl_file(nuclei_path, shared_records)

        # 9th format: OCSF .jsonl.gz containing:
        #   - Cloud-identity-ONLY events (no IP, no hostname) for the 3 cloud assets across shared CVEs
        #   - Managed host events for the 3 managed hosts across shared CVEs
        #   - 3 OCSF 2003 Compliance checks on the 3 cloud assets
        #   - Trap 2: 2 Azure shadow VMs with identical short name "shadow-vm" in distinct RGs (MUST NOT merge)
        ocsf_gz_path = tmp_dir / "fusion_ocsf.jsonl.gz"
        ocsf_events: List[Dict[str, Any]] = []
        ev_idx = 0
        for cve_idx, cve in enumerate(shared_cves):
            cwe = _CWE_POOL[cve_idx % len(_CWE_POOL)]
            _, _, q_sev, cvss, vec = _SEVERITY_LEVELS[cve_idx % len(_SEVERITY_LEVELS)]
            for c in cloud_specs:
                ent = _deterministic_hex(seed, "s2_cloud", ev_idx)
                ocsf_events.append(
                    _make_ocsf_2002_event(
                        uid=f"fusion-ocsf-cloud-{ev_idx:06d}-{ent[:12]}",
                        cve=cve,
                        cwe=cwe,
                        cvss=cvss,
                        vec=vec,
                        severity_id=q_sev,
                        provider=c.provider,
                        account_id=c.account_id,
                        region=c.region,
                        resource_uid=c.resource_uid,
                        resource_type=c.resource_type,
                        ip=None,
                        hostname=None,
                        entropy_hex=ent,
                    )
                )
                ev_idx += 1
            for h in managed_hosts:
                ent = _deterministic_hex(seed, "s2_host", ev_idx)
                ocsf_events.append(
                    _make_ocsf_2002_event(
                        uid=f"fusion-ocsf-host-{ev_idx:06d}-{ent[:12]}",
                        cve=cve,
                        cwe=cwe,
                        cvss=cvss,
                        vec=vec,
                        severity_id=q_sev,
                        provider="OnPrem",
                        account_id="example-dc-01",
                        region="us-east-1",
                        resource_uid=h.hostname,
                        resource_type="Server",
                        ip=h.ip,
                        hostname=h.hostname,
                        entropy_hex=ent,
                    )
                )
                ev_idx += 1

        for c_i, c in enumerate(cloud_specs):
            ent = _deterministic_hex(seed, "s2_cspm", c_i)
            ocsf_events.append(
                _make_ocsf_2003_event(
                    uid=f"fusion-ocsf-cspm-{c_i:03d}-{ent[:12]}",
                    control=f"CSPM.FUSION.{c_i + 1:02d}",
                    provider=c.provider,
                    account_id=c.account_id,
                    region=c.region,
                    resource_uid=c.resource_uid,
                    resource_type=c.resource_type,
                    ip=None,
                    hostname=None,
                    entropy_hex=ent,
                )
            )

        # Trap 2: Cross-RG Azure shadow VMs sharing short name "shadow-vm" + same CVE-2023-29018
        for rg_i, rg_name in enumerate(("shadow-rg-alpha", "shadow-rg-beta")):
            ent = _deterministic_hex(seed, "s2_trap2", rg_i)
            shadow_arm = (
                f"/subscriptions/00000000-0000-4000-8000-000000000099/resourceGroups/{rg_name}"
                "/providers/Microsoft.Compute/virtualMachines/shadow-vm"
            )
            ocsf_events.append(
                _make_ocsf_2002_event(
                    uid=f"fusion-ocsf-trap2-{rg_i}-{ent[:12]}",
                    cve=trap2_cve,
                    cwe="CWE-287",
                    cvss=8.1,
                    vec="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    severity_id=4,
                    provider="Azure",
                    account_id="00000000-0000-4000-8000-000000000099",
                    region="eastus",
                    resource_uid=shadow_arm,
                    resource_type="Azure::Compute::VirtualMachine",
                    ip=None,
                    hostname="shadow-vm",
                    entropy_hex=ent,
                )
            )

        with gzip.open(ocsf_gz_path, "wt", encoding="utf-8", compresslevel=1) as gfh:
            for ev in ocsf_events:
                gfh.write(json.dumps(ev, separators=(",", ":"), allow_nan=False) + "\n")

        scan_files: List[Path] = [
            nessus_xml_path,
            nessus_csv_path,
            openvas_xml_path,
            qualys_xml_path,
            qualys_csv_path,
            nmap_xml_path,
            sarif_path,
            nuclei_path,
            ocsf_gz_path,
        ]
        expected_raw_total = (len(shared_records) * 8) + 2 + len(ocsf_events)

        intel_paths = _write_offline_intel_snapshots(
            tmp_dir / "intel",
            all_cves,
            rng,
            kev_cves={shared_cves[0], shared_cves[1]},
        )

        db_path = tmp_dir / "fusion.vpp.db"
        run_id = "s2-cross-scanner-fusion"
        db = VppDatabase(db_path)
        ctx = _make_bench_ctx(tmp_dir, db, run_id, profile="bod-26-04")
        bundle = ConfigProjector.load_packaged_default_bundle()
        matcher = AssetContextMatcher.from_file(assets_path, pfh=ctx.pfh)
        decisions_reg = DecisionsRegistry.from_file(decisions_path, pfh=ctx.pfh)
        detector = SchemaDetector(PARSER_SPECS)

        def _iter_all_nine() -> Iterator[List[Dict[str, Any]]]:
            for path in scan_files:
                det = detector.select(ctx, path, allow_large=True)
                parser = det.parser_cls(ctx, path, allow_large=True)
                for batch in parser.iter_batches(batch_size=batch_size):
                    if batch:
                        yield batch

        db.ensure_run(
            run_id,
            vpp_version=str(VPP_VERSION),
            profile="bod-26-04",
            input_files=[p.name for p in scan_files],
        )

        t_ing0 = time.perf_counter()
        ingest_stats = db.ingest_normalized_batches(
            run_id,
            _iter_all_nine(),
            asset_matcher=matcher,
        )
        ingest_sec = time.perf_counter() - t_ing0

        _hydrate_enrichment(ctx, db, run_id, intel_paths)

        t_pipe0 = time.perf_counter()
        run_v2_duckdb_pipeline(
            ctx,
            bundle=bundle,
            profile="bod-26-04",
            nmap_path=str(nmap_xml_path),
            decisions_registry=decisions_reg,
        )
        cp_stats = db.checkpoint()
        pipeline_sec = time.perf_counter() - t_pipe0

        raw_findings_total = int(ingest_stats["raw_findings_ingested"])
        unique_findings = int(ingest_stats["unique_findings_ingested"])
        deduplicated_findings = int(ingest_stats["deduplicated_findings"])
        if raw_findings_total != expected_raw_total:
            raise RuntimeError(
                f"Section 2 raw finding count mismatch: expected={expected_raw_total}, ingested={raw_findings_total}."
            )

        fmt_row = db.execute(
            "SELECT COUNT(DISTINCT source_format) FROM finding_evidence WHERE run_id = ?",
            [run_id],
        ).fetchone()
        formats_fused = int(fmt_row[0] or 0) if fmt_row else 0
        if formats_fused != 9:
            raise RuntimeError(f"Section 2 expected 9 fused source formats, observed {formats_fused}.")

        # Verify NAT/shadow traps did NOT falsely merge
        trap1_row = db.execute(
            "SELECT COUNT(DISTINCT asset_id), COUNT(*) FROM findings WHERE run_id = ? AND primary_cve = ?",
            [run_id, trap1_cve],
        ).fetchone()
        trap2_row = db.execute(
            "SELECT COUNT(DISTINCT asset_id), COUNT(*) FROM findings WHERE run_id = ? AND primary_cve = ?",
            [run_id, trap2_cve],
        ).fetchone()
        trap1_assets = int(trap1_row[0] or 0) if trap1_row else 0
        trap2_assets = int(trap2_row[0] or 0) if trap2_row else 0

        false_merges = max(0, 2 - trap1_assets) + max(0, 2 - trap2_assets)
        false_merge_rate = float(false_merges) / 2.0
        if false_merges != 0:
            raise RuntimeError(
                f"Section 2 false merge detected on NAT/shadow traps: "
                f"trap1_assets={trap1_assets}, trap2_assets={trap2_assets}."
            )

        # Verify all 3 cloud assets correlated OCSF cloud-only identities with traditional scanners
        cloud_assets_correlated = 0
        for c in cloud_specs:
            ev_fmts = {
                str(r[0])
                for r in db.execute(
                    """
                    SELECT DISTINCT fe.source_format
                    FROM finding_evidence fe
                    JOIN findings f
                      ON fe.run_id = f.run_id AND fe.finding_id = f.finding_id
                    WHERE f.run_id = ? AND f.asset_id = ?
                    """,
                    [run_id, c.asset_id],
                ).fetchall()
                if r[0]
            }
            if "ocsf" in ev_fmts and len(ev_fmts - {"ocsf"}) >= 1:
                cloud_assets_correlated += 1

        cloud_correlation_accuracy = float(cloud_assets_correlated) / float(len(cloud_specs))
        if cloud_assets_correlated != len(cloud_specs):
            raise RuntimeError(
                f"Section 2 cloud correlation incomplete: correlated={cloud_assets_correlated}/{len(cloud_specs)}."
            )

        wal_after = int(cp_stats["wal_bytes_after"])
        if wal_after != 0:
            raise RuntimeError(f"Section 2 expected checkpoint_wal_bytes_after == 0, got {wal_after}.")

        duplicates_collapsed = max(0, raw_findings_total - unique_findings)
        dedup_compression_pct = (100.0 * float(duplicates_collapsed)) / float(max(raw_findings_total, 1))

        return {
            "formats_fused": formats_fused,
            "raw_findings_total": raw_findings_total,
            "unique_findings": unique_findings,
            "duplicates_collapsed": duplicates_collapsed,
            "deduplicated_findings": deduplicated_findings,
            "dedup_compression_pct": round(dedup_compression_pct, 2),
            "false_merges": false_merges,
            "false_merge_rate": round(false_merge_rate, 6),
            "cloud_assets_correlated": cloud_assets_correlated,
            "cloud_correlation_accuracy": round(cloud_correlation_accuracy, 6),
            "ingest_sec": round(ingest_sec, 4),
            "pipeline_sec": round(pipeline_sec, 4),
            "checkpoint_wal_bytes_after": wal_after,
        }
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Section 3: Governance, VEX & Extended Threat-Intel Overlays (4 Sources)
# ---------------------------------------------------------------------------


def _bench_openvex_020(*, vex_statements: int, seed: int) -> Dict[str, Any]:
    rng = random.Random(seed + 301)
    tmp_dir = Path(tempfile.mkdtemp(prefix="vpp_s3_openvex_"))
    db: Optional[VppDatabase] = None

    try:
        target_image = "ghcr.io/example-org/edge-01:1.0.0"
        target_oci_purl = "pkg:oci/edge-01@1.0.0?repository_url=ghcr.io/example-org/edge-01"
        kev_cve = "CVE-2021-44228"
        kev_purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        suppress_cve = "CVE-2022-30001"
        suppress_purl = "pkg:pypi/example-codec@1.0.0"

        statements: List[Dict[str, Any]] = [
            {
                "@id": "stmt-openvex-000000",
                "vulnerability": {"name": kev_cve},
                "timestamp": "2026-11-24T12:00:00Z",
                "products": [
                    {
                        "@id": target_oci_purl,
                        "subcomponents": [{"@id": kev_purl}],
                    }
                ],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "JNDI lookup disabled via container entrypoint flags.",
            }
        ]
        if vex_statements >= 2:
            statements.append(
                {
                    "@id": "stmt-openvex-000001",
                    "vulnerability": {"name": suppress_cve},
                    "timestamp": "2026-11-24T12:00:00Z",
                    "products": [
                        {
                            "@id": target_oci_purl,
                            "subcomponents": [{"@id": suppress_purl}],
                        }
                    ],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_present",
                    "impact_statement": "Optional codec module is stripped during image build.",
                }
            )
        statuses_cycle = ("not_affected", "fixed", "affected", "under_investigation")
        just_cycle = (
            "component_not_present",
            "vulnerable_code_not_present",
            "vulnerable_code_not_in_execute_path",
            "inline_mitigations_already_exist",
        )
        for idx in range(len(statements), vex_statements):
            st = statuses_cycle[idx % len(statuses_cycle)]
            entry: Dict[str, Any] = {
                "@id": f"stmt-openvex-{idx:06d}",
                "vulnerability": {"name": f"CVE-2023-{20000 + idx}"},
                "timestamp": "2026-11-24T12:00:00Z",
                "products": [
                    {
                        "@id": target_oci_purl,
                        "subcomponents": [{"@id": f"pkg:pypi/lib-{idx % 200}@1.{idx % 10}.0"}],
                    }
                ],
                "status": st,
            }
            if st == "not_affected":
                entry["justification"] = just_cycle[idx % len(just_cycle)]
                entry["impact_statement"] = f"Verified non-reachable in service build {idx}."
            elif st == "affected":
                entry["action_statement"] = "Upgrade dependency in next release train."
            statements.append(entry)

        openvex_doc = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.invalid/vex/openvex-bench-001",
            "author": "platform-security@example.invalid",
            "timestamp": "2026-11-24T12:00:00Z",
            "version": 1,
            "statements": statements,
        }
        vex_path = tmp_dir / "bench_openvex.json"
        vex_path.write_text(
            json.dumps(openvex_doc, separators=(",", ":"), allow_nan=False),
            encoding="utf-8",
        )

        db_path = tmp_dir / "vex.vpp.db"
        run_id = "s3-openvex"
        db = VppDatabase(db_path)
        ctx = _make_bench_ctx(tmp_dir, db, run_id, profile="bod-26-04")
        bundle = ConfigProjector.load_packaged_default_bundle()

        t_load0 = time.perf_counter()
        vex_reg = load_vex_files([vex_path], pfh=ctx.pfh)
        load_sec = max(time.perf_counter() - t_load0, 1e-6)
        load_ms = load_sec * 1000.0

        if len(vex_reg) != vex_statements:
            raise RuntimeError(
                f"OpenVEX statement count mismatch: expected={vex_statements}, loaded={len(vex_reg)}."
            )

        # Verify TriageDecisionPass enforces VEX_CONFLICT_OVERRIDE on CISA KEV + BOD 26-04 P1
        assets_path = tmp_dir / "assets.yaml"
        assets_path.write_text(
            "\n".join(
                [
                    "version: v2",
                    "rules:",
                    "  - id: rule-vex-edge",
                    "    asset_id: vex-edge-01",
                    "    aliases:",
                    f"      - {target_image}",
                    "      - 198.51.100.88",
                    "      - edge-01.example.invalid",
                    "    internet_facing: true",
                    "    criticality: critical",
                    "    owner: platform-sec",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        matcher = AssetContextMatcher.from_file(assets_path, pfh=ctx.pfh)

        sarif_path = tmp_dir / "vex_probe.sarif"
        probe_results: List[Dict[str, Any]] = [
            {
                "ruleId": kev_cve,
                "level": "error",
                "message": {"text": f"Remote code execution via JNDI lookup ({kev_cve}) in {kev_purl}."},
                "properties": {
                    "imageName": target_image,
                    "purl": kev_purl,
                    "cve": kev_cve,
                    "cwe": "CWE-502",
                    "security-severity": "9.8",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "pom.xml"},
                            "region": {"startLine": 42},
                        }
                    }
                ],
            }
        ]
        probe_cves = [kev_cve]
        if vex_statements >= 2:
            probe_results.append(
                {
                    "ruleId": suppress_cve,
                    "level": "warning",
                    "message": {"text": f"Optional codec bug ({suppress_cve}) in {suppress_purl}."},
                    "properties": {
                        "imageName": target_image,
                        "purl": suppress_purl,
                        "cve": suppress_cve,
                        "cwe": "CWE-200",
                        "security-severity": "5.3",
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "requirements.txt"},
                                "region": {"startLine": 15},
                            }
                        }
                    ],
                }
            )
            probe_cves.append(suppress_cve)

        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Trivy", "version": "0.58.0", "rules": []}},
                    "properties": {"imageName": target_image},
                    "results": probe_results,
                }
            ],
        }
        sarif_path.write_text(json.dumps(sarif_doc, allow_nan=False), encoding="utf-8")

        db.ensure_run(
            run_id,
            vpp_version=str(VPP_VERSION),
            profile="bod-26-04",
            input_files=[sarif_path.name],
        )
        det = SchemaDetector(PARSER_SPECS).select(ctx, sarif_path, allow_large=True)
        parser = det.parser_cls(ctx, sarif_path, allow_large=True)
        db.ingest_normalized_batches(run_id, parser.iter_batches(batch_size=100), asset_matcher=matcher)

        intel_paths = _write_offline_intel_snapshots(
            tmp_dir / "intel",
            probe_cves,
            rng,
            kev_cves={kev_cve},
        )
        _hydrate_enrichment(ctx, db, run_id, intel_paths)

        passes_out = run_v2_duckdb_pipeline(
            ctx,
            bundle=bundle,
            profile="bod-26-04",
            vex_registry=vex_reg,
        )
        triage_res = passes_out.get("Triage@2.0")

        td_row = db.execute(
            """
            SELECT td.decision_status, td.vex_status, td.vex_rationale
            FROM triage_decisions td
            JOIN findings f ON td.run_id = f.run_id AND td.finding_id = f.finding_id
            WHERE td.run_id = ? AND f.primary_cve = ?
            """,
            [run_id, kev_cve],
        ).fetchone()
        ledger = ctx.services.ledger
        ledger_entries = ledger.snapshot().entries if ledger is not None else []
        has_ledger_override = any(
            entry.why.reason_code == VEX_CONFLICT_OVERRIDE_REASON_CODE
            for entry in ledger_entries
        )

        override_verified = bool(
            triage_res is not None
            and int((triage_res.data or {}).get("vex_conflict_overrides") or 0) >= 1
            and td_row is not None
            and str(td_row[0]) == "active"
            and str(td_row[1]) == "conflict_override"
            and VEX_CONFLICT_OVERRIDE_REASON_CODE in str(td_row[2] or "")
            and has_ledger_override
        )
        if not override_verified:
            raise RuntimeError(
                "Section 3 OpenVEX VEX_CONFLICT_OVERRIDE verification failed under TriageDecisionPass."
            )

        return {
            "statements_count": len(vex_reg),
            "load_ms": round(load_ms, 3),
            "statements_per_sec": round(float(len(vex_reg)) / load_sec, 2),
            "conflict_overrides_verified": True,
        }
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _bench_cyclonedx_vex_15(*, vex_statements: int) -> Dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="vpp_s3_cdxvex_"))
    try:
        ctx = _make_bench_ctx(tmp_dir, None, "s3-cdxvex", profile="bod-26-04")
        components: List[Dict[str, Any]] = []
        vulnerabilities: List[Dict[str, Any]] = []
        cdx_states = ("not_affected", "resolved", "exploitable", "in_triage")
        cdx_justs = (
            "code_not_present",
            "code_not_reachable",
            "requires_configuration",
            "protected_at_runtime",
        )

        for idx in range(vex_statements):
            bom_ref = f"comp-cdx-{idx:06d}"
            purl = f"pkg:pypi/cdx-pkg-{idx:06d}@2.{idx % 10}.0"
            components.append(
                {
                    "type": "library",
                    "bom-ref": bom_ref,
                    "name": f"cdx-pkg-{idx:06d}",
                    "version": f"2.{idx % 10}.0",
                    "purl": purl,
                }
            )
            state = "not_affected" if idx == 0 else cdx_states[idx % len(cdx_states)]
            analysis: Dict[str, Any] = {
                "state": state,
                "detail": f"Static reachability analysis verified entry {idx}.",
            }
            if state == "not_affected":
                analysis["justification"] = cdx_justs[idx % len(cdx_justs)]
            vulnerabilities.append(
                {
                    "bom-ref": f"cdx-vex-{idx:06d}",
                    "id": f"CVE-2024-{30000 + idx}",
                    "analysis": analysis,
                    "affects": [{"ref": bom_ref}],
                }
            )

        cdx_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000220",
            "version": 1,
            "metadata": {
                "timestamp": "2026-11-24T12:00:00Z",
                "authors": [{"name": "platform-security@example.invalid"}],
            },
            "components": components,
            "vulnerabilities": vulnerabilities,
        }
        cdx_path = tmp_dir / "bench_cyclonedx_vex.json"
        cdx_path.write_text(
            json.dumps(cdx_doc, separators=(",", ":"), allow_nan=False),
            encoding="utf-8",
        )

        t_load0 = time.perf_counter()
        vex_reg = load_vex_files([cdx_path], pfh=ctx.pfh)
        load_sec = max(time.perf_counter() - t_load0, 1e-6)
        load_ms = load_sec * 1000.0

        if len(vex_reg) != vex_statements:
            raise RuntimeError(
                f"CycloneDX VEX statement count mismatch: expected={vex_statements}, loaded={len(vex_reg)}."
            )

        # Verify BOM-ref -> PURL exact match and fail-closed version mismatch
        match_eval = vex_reg.evaluate_finding(
            cve_ids=["CVE-2024-30000"],
            package_purl="pkg:pypi/cdx-pkg-000000@2.0.0",
            in_kev=False,
            profile="default",
        )
        mismatch_eval = vex_reg.evaluate_finding(
            cve_ids=["CVE-2024-30000"],
            package_purl="pkg:pypi/cdx-pkg-000000@9.9.9",
            in_kev=False,
            profile="default",
        )
        if not (match_eval.matched and match_eval.suppress and not mismatch_eval.matched):
            raise RuntimeError("Section 3 CycloneDX VEX PURL/BOM-ref matching verification failed.")

        return {
            "statements_count": len(vex_reg),
            "load_ms": round(load_ms, 3),
            "statements_per_sec": round(float(len(vex_reg)) / load_sec, 2),
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _bench_gitops_overlays(*, gitops_fragments: int) -> Dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="vpp_s3_gitops_"))
    try:
        ctx = _make_bench_ctx(tmp_dir, None, "s3-gitops", profile="bod-26-04")
        assets_dir = tmp_dir / "assets.d"
        decisions_dir = tmp_dir / "decisions.d"
        assets_dir.mkdir(parents=True, exist_ok=True)
        decisions_dir.mkdir(parents=True, exist_ok=True)

        if gitops_fragments >= 2:
            n_asset_frags = gitops_fragments // 2
            n_decision_frags = gitops_fragments - n_asset_frags
        else:
            n_asset_frags = 1
            n_decision_frags = 0

        for idx in range(n_asset_frags):
            lines: List[str] = ["version: v2"]
            if idx == 0:
                lines.extend(
                    [
                        "defaults:",
                        "  criticality: medium",
                        "  internet_facing: false",
                        "  owner: platform-sec",
                    ]
                )
            lines.append("rules:")
            for sub in range(2):
                seq = idx * 2 + sub
                ip = _test_net_ip(seq)
                host = f"gitops-asset-{seq:05d}.example.invalid"
                lines.extend(
                    [
                        f"  - id: gitops-rule-{seq:05d}",
                        f"    asset_id: gitops-asset-{seq:05d}",
                        "    cidrs:",
                        f"      - {ip}/32",
                        "    hostnames:",
                        f"      - {host}",
                        f"    internet_facing: {str(seq % 3 == 0).lower()}",
                        f"    criticality: {'high' if seq % 2 == 0 else 'medium'}",
                        "    owner: gitops-team",
                    ]
                )
            (assets_dir / f"{idx:04d}_assets.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")

        for idx in range(n_decision_frags):
            lines = ["version: v2", "decisions:"]
            for sub in range(2):
                seq = idx * 2 + sub
                lines.extend(
                    [
                        f"  - id: gitops-dec-{seq:05d}",
                        f"    asset_id: gitops-asset-{seq % max(1, n_asset_frags * 2):05d}",
                        f"    cve_or_rule_id: \"CVE-2024-{40000 + seq}\"",
                        "    status: deferred",
                        f"    rationale: \"Scheduled remediation wave {seq % 12}.\"",
                        "    owner: gitops-team",
                        "    created_at: \"2026-10-01\"",
                        "    expires_at: \"2027-06-01\"",
                        "    assumptions:",
                        "      in_kev: false",
                        "      max_epss: 0.15",
                    ]
                )
            (decisions_dir / f"{idx:04d}_decisions.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")

        t_load0 = time.perf_counter()
        matcher, assets_sha = AssetContextMatcher.from_file_with_sha256(assets_dir, pfh=ctx.pfh)
        decisions_reg, decisions_sha = DecisionsRegistry.from_file_with_sha256(decisions_dir, pfh=ctx.pfh)
        load_sec = max(time.perf_counter() - t_load0, 1e-6)
        load_ms = load_sec * 1000.0

        if not (assets_sha.startswith("sha256:") and decisions_sha.startswith("sha256:")):
            raise RuntimeError("Section 3 GitOps overlay SHA-256 verification failed.")

        expected_loaded = (n_asset_frags * 2) + (n_decision_frags * 2)
        actual_loaded = len(matcher.rules) + len(decisions_reg.entries)
        if actual_loaded != expected_loaded:
            raise RuntimeError(
                f"Section 3 GitOps loaded count mismatch: expected={expected_loaded}, actual={actual_loaded}."
            )

        # Verify fail-closed conflict detection across both assets.d/ and decisions.d/
        conflict_assets_dir = tmp_dir / "conflict_assets.d"
        conflict_assets_dir.mkdir(parents=True, exist_ok=True)
        (conflict_assets_dir / "01_a.yaml").write_text(
            "version: v2\nrules:\n  - id: dup-rule-01\n    hostnames:\n      - a.example.invalid\n    criticality: high\n",
            encoding="utf-8",
        )
        (conflict_assets_dir / "02_b.yaml").write_text(
            "version: v2\nrules:\n  - id: dup-rule-01\n    hostnames:\n      - a.example.invalid\n    criticality: low\n",
            encoding="utf-8",
        )
        assets_conflict_caught = False
        try:
            AssetContextMatcher.from_file_with_sha256(conflict_assets_dir, pfh=ctx.pfh)
        except ValueError:
            assets_conflict_caught = True

        conflict_decisions_dir = tmp_dir / "conflict_decisions.d"
        conflict_decisions_dir.mkdir(parents=True, exist_ok=True)
        (conflict_decisions_dir / "01_a.yaml").write_text(
            "version: v2\ndecisions:\n  - id: dup-dec-01\n    asset_id: gitops-asset-00000\n"
            "    cve_or_rule_id: CVE-2024-49999\n    status: deferred\n    rationale: First rationale.\n",
            encoding="utf-8",
        )
        (conflict_decisions_dir / "02_b.yaml").write_text(
            "version: v2\ndecisions:\n  - id: dup-dec-01\n    asset_id: gitops-asset-00000\n"
            "    cve_or_rule_id: CVE-2024-49999\n    status: accepted\n    rationale: Conflicting rationale.\n",
            encoding="utf-8",
        )
        decisions_conflict_caught = False
        try:
            DecisionsRegistry.from_file_with_sha256(conflict_decisions_dir, pfh=ctx.pfh)
        except ValueError:
            decisions_conflict_caught = True

        conflict_detection_verified = bool(assets_conflict_caught and decisions_conflict_caught)
        if not conflict_detection_verified:
            raise RuntimeError("Section 3 GitOps overlay conflict detection failed.")

        return {
            "fragments_count": int(gitops_fragments),
            "rules_and_decisions_loaded": actual_loaded,
            "load_ms": round(load_ms, 3),
            "fragments_per_sec": round(float(gitops_fragments) / load_sec, 2),
            "conflict_detection_verified": True,
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _bench_vulncheck_euvd_sqlite(*, intel_records: int) -> Dict[str, Any]:
    tmp_dir = Path(tempfile.mkdtemp(prefix="vpp_s3_intel_"))
    prev_hmac = os.environ.get("VP_SQLITE_HMAC_KEY")

    try:
        ctx = _make_bench_ctx(tmp_dir, None, "s3-intel", profile="bod-26-04")
        cache_dir = tmp_dir / "extended_intel_cache"

        cve_list: List[str] = []
        vc_records: List[VulnCheckKevRecord] = []
        euvd_records: List[EuvdRecord] = []
        for idx in range(intel_records):
            year = 2020 + (idx % 6)
            cve = f"CVE-{year}-{10000 + idx}"
            cve_list.append(cve)
            vc_records.append(
                VulnCheckKevRecord(
                    cve_id=cve,
                    in_vulncheck_kev=True,
                    vulncheck_ransomware=(idx % 7 == 0),
                    date_added="2025-05-01",
                    vendor_project="ExampleVendor",
                    product=f"Service-{idx % 50}",
                    xdb_count=(idx % 4) + 1,
                    reported_exploitation_count=(idx % 3) + 1,
                    sources=("vulncheck-xdb",),
                )
            )
            euvd_records.append(
                EuvdRecord(
                    cve_id=cve,
                    euvd_id=f"EUVD-{year}-{20000 + idx}",
                    euvd_exploited=(idx % 5 == 0),
                    euvd_score=9.1 if (idx % 4 == 0) else 7.4,
                    date_published="2025-05-02",
                    enisa_id=f"ENISA-{idx:06d}",
                    aliases=(cve,),
                )
            )

        ephemeral_key = secrets.token_hex(32)
        os.environ["VP_SQLITE_HMAC_KEY"] = ephemeral_key

        t_build0 = time.perf_counter()
        cache = VulnCheckEuvdCache(cache_dir=cache_dir, pfh=ctx.pfh, create_if_missing=True)
        cache.save_vulncheck_records(vc_records, replace=True, source="bench-vulncheck-synthetic")
        cache.save_euvd_records(euvd_records, replace=True, source="bench-euvd-synthetic")
        build_and_sign_ms = (time.perf_counter() - t_build0) * 1000.0

        t_lookup0 = time.perf_counter()
        ro_cache = VulnCheckEuvdCache(cache_dir=cache_dir, pfh=ctx.pfh, create_if_missing=False)
        meta = ro_cache.metadata()
        overlays = ro_cache.lookup_many(cve_list)
        verify_and_lookup_sec = max(time.perf_counter() - t_lookup0, 1e-6)
        verify_and_lookup_ms = verify_and_lookup_sec * 1000.0

        if len(overlays) != intel_records:
            raise RuntimeError(
                f"Section 3 VulnCheck/EUVD lookup count mismatch: expected={intel_records}, got={len(overlays)}."
            )

        # Untimed fail-closed check: removing VP_SQLITE_HMAC_KEY MUST fail verification
        os.environ.pop("VP_SQLITE_HMAC_KEY", None)
        fail_closed_without_key = False
        try:
            VulnCheckEuvdCache(cache_dir=cache_dir, pfh=ctx.pfh, create_if_missing=False)
        except ValueError:
            fail_closed_without_key = True

        hmac_verified = bool(
            meta.get("hmac_enabled") is True
            and meta.get("signature_mode") == "hmac-sha256"
            and fail_closed_without_key
        )
        if not hmac_verified:
            raise RuntimeError("Section 3 VulnCheck/EUVD HMAC verification failed.")

        return {
            "records_count": int(intel_records),
            "build_and_sign_ms": round(build_and_sign_ms, 3),
            "verify_and_lookup_ms": round(verify_and_lookup_ms, 3),
            "lookups_per_sec": round(float(intel_records) / verify_and_lookup_sec, 2),
            "hmac_verified": True,
        }
    finally:
        if prev_hmac is None:
            os.environ.pop("VP_SQLITE_HMAC_KEY", None)
        else:
            os.environ["VP_SQLITE_HMAC_KEY"] = prev_hmac
        shutil.rmtree(tmp_dir, ignore_errors=True)


def run_section3_governance_and_intel(
    *,
    vex_statements: int,
    gitops_fragments: int,
    intel_records: int,
    seed: int,
) -> Dict[str, Any]:
    return {
        "openvex-0.2.0": _bench_openvex_020(vex_statements=vex_statements, seed=seed),
        "cyclonedx-vex-1.5": _bench_cyclonedx_vex_15(vex_statements=vex_statements),
        "gitops-overlays": _bench_gitops_overlays(gitops_fragments=gitops_fragments),
        "vulncheck-euvd-sqlite": _bench_vulncheck_euvd_sqlite(intel_records=intel_records),
    }


# ---------------------------------------------------------------------------
# Section 4: All 11 `vpp assets compile` CMDB & Cloud Inventory Compilers
# ---------------------------------------------------------------------------


def _write_cmdb_source_file(source: str, out_dir: Path, count: int) -> Path:
    if source == "netbox-json":
        path = out_dir / "netbox_devices.json"
        payload = {
            "count": count,
            "results": [
                {
                    "id": idx + 1,
                    "name": f"nb-dev-{idx:05d}.example.invalid",
                    "status": {"value": "active"},
                    "primary_ip4": {
                        "address": f"{_test_net_ip(idx)}/24",
                        "dns_name": f"nb-dev-{idx:05d}.example.invalid",
                    },
                    "device_role": {"name": "edge-server"},
                    "site": {"name": "dc-east"},
                    "tenant": {"name": "platform-sec"},
                    "platform": {"name": "ubuntu-24.04"},
                    "tags": [{"name": "prod"}, {"name": "criticality:high"}],
                }
                for idx in range(count)
            ],
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "netbox-csv":
        path = out_dir / "netbox_devices.csv"
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["name", "status", "primary_ip4", "device_role", "site", "tenant", "platform", "tags"])
            for idx in range(count):
                writer.writerow(
                    [
                        f"nb-csv-{idx:05d}.example.invalid",
                        "active",
                        f"{_test_net_ip(idx)}/24",
                        "app-server",
                        "dc-east",
                        "platform-sec",
                        "ubuntu-24.04",
                        "prod,criticality:high",
                    ]
                )
        return path

    if source == "aws-ec2":
        path = out_dir / "aws_ec2.json"
        payload = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": f"i-{idx:017x}",
                            "State": {"Name": "running"},
                            "VpcId": "vpc-0123456789abcdef0",
                            "SubnetId": "subnet-0123456789abcdef0",
                            "InstanceType": "m6i.large",
                            "Placement": {"AvailabilityZone": "us-east-1a"},
                            "PrivateIpAddress": _test_net_ip(idx),
                            "PublicDnsName": f"aws-ec2-{idx:05d}.example.invalid",
                            "Tags": [
                                {"Key": "Name", "Value": f"aws-ec2-{idx:05d}.example.invalid"},
                                {"Key": "owner", "Value": "cloud-ops"},
                                {"Key": "env", "Value": "prod"},
                                {"Key": "criticality", "Value": "high"},
                                {"Key": "internet_facing", "Value": "true" if idx % 3 == 0 else "false"},
                            ],
                        }
                        for idx in range(count)
                    ]
                }
            ]
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "gcp-compute":
        path = out_dir / "gcp_compute.json"
        payload = {
            "items": [
                {
                    "id": str(1000000000 + idx),
                    "name": f"gcp-vm-{idx:05d}",
                    "hostname": f"gcp-vm-{idx:05d}.example.invalid",
                    "status": "RUNNING",
                    "zone": "projects/example-prod-01/zones/us-central1-a",
                    "machineType": "projects/example-prod-01/zones/us-central1-a/machineTypes/n2-standard-4",
                    "networkInterfaces": [
                        {
                            "networkIP": _test_net_ip(idx),
                            "accessConfigs": [{"natIP": _test_net_ip(idx)}] if idx % 3 == 0 else [],
                        }
                    ],
                    "labels": {
                        "owner": "cloud-ops",
                        "env": "prod",
                        "criticality": "high",
                        "internet_facing": "true" if idx % 3 == 0 else "false",
                    },
                }
                for idx in range(count)
            ]
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "azure-vm":
        path = out_dir / "azure_vms.json"
        payload = {
            "value": [
                {
                    "id": (
                        f"/subscriptions/00000000-0000-4000-8000-000000000001/resourceGroups/rg-prod-{idx % 10:02d}"
                        f"/providers/Microsoft.Compute/virtualMachines/az-vm-{idx:05d}"
                    ),
                    "name": f"az-vm-{idx:05d}",
                    "type": "Microsoft.Compute/virtualMachines",
                    "resourceGroup": f"rg-prod-{idx % 10:02d}",
                    "location": "eastus",
                    "vmId": f"00000000-0000-4000-8000-{idx + 1:012x}",
                    "powerState": "VM running",
                    "privateIps": _test_net_ip(idx),
                    "fqdns": f"az-vm-{idx:05d}.example.invalid",
                    "tags": {
                        "owner": "cloud-ops",
                        "env": "prod",
                        "criticality": "high",
                        "internet_facing": "true" if idx % 3 == 0 else "false",
                    },
                }
                for idx in range(count)
            ]
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "servicenow-json":
        path = out_dir / "servicenow_cmdb.json"
        payload = {
            "result": [
                {
                    "sys_id": f"{idx + 1:032x}",
                    "sys_class_name": "cmdb_ci_linux_server",
                    "name": f"snow-ci-{idx:05d}",
                    "host_name": f"snow-ci-{idx:05d}",
                    "fqdn": f"snow-ci-{idx:05d}.example.invalid",
                    "dns_domain": "example.invalid",
                    "ip_address": _test_net_ip(idx),
                    "install_status": "1",
                    "operational_status": "1",
                    "business_criticality": "2 - somewhat critical",
                    "u_internet_facing": "true" if idx % 3 == 0 else "false",
                    "owned_by": "platform-sec",
                    "environment": "production",
                    "os": "Ubuntu",
                    "os_version": "24.04 LTS",
                }
                for idx in range(count)
            ]
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "qualys-asset-xml":
        path = out_dir / "qualys_assets.xml"
        with path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
            fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
            fh.write("<ServiceResponse><responseCode>SUCCESS</responseCode><data>\n")
            buf: List[str] = []
            for idx in range(count):
                host = f"q-xml-{idx:05d}.example.invalid"
                ip = _test_net_ip(idx)
                buf.append(
                    "  <HostAsset>\n"
                    f"    <id>{100000 + idx}</id>\n"
                    f"    <name>{host}</name>\n"
                    f"    <fqdn>{host}</fqdn>\n"
                    f"    <address>{ip}</address>\n"
                    "    <os>Ubuntu 24.04 LTS</os>\n"
                    "    <tags><list>"
                    "<TagSimple><name>prod</name></TagSimple>"
                    "<TagSimple><name>owner:sec-ops</name></TagSimple>"
                    "</list></tags>\n"
                    "  </HostAsset>\n"
                )
                if len(buf) >= 1000:
                    fh.write("".join(buf))
                    buf.clear()
            if buf:
                fh.write("".join(buf))
            fh.write("</data></ServiceResponse>\n")
        return path

    if source == "qualys-asset-json":
        path = out_dir / "qualys_assets.json"
        payload = {
            "ServiceResponse": {
                "responseCode": "SUCCESS",
                "data": [
                    {
                        "HostAsset": {
                            "id": 200000 + idx,
                            "name": f"q-json-{idx:05d}.example.invalid",
                            "fqdn": f"q-json-{idx:05d}.example.invalid",
                            "address": _test_net_ip(idx),
                            "os": "Ubuntu 24.04 LTS",
                            "tags": {
                                "list": [
                                    {"TagSimple": {"name": "prod"}},
                                    {"TagSimple": {"name": "owner:sec-ops"}},
                                ]
                            },
                        }
                    }
                    for idx in range(count)
                ],
            }
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "crowdstrike-hosts-json":
        path = out_dir / "crowdstrike_hosts.json"
        payload = {
            "resources": [
                {
                    "device_id": f"cs{idx + 1:030x}",
                    "hostname": f"cs-host-{idx:05d}",
                    "machine_domain": "example.invalid",
                    "local_ip": _test_net_ip(idx),
                    "external_ip": _test_net_ip(idx),
                    "platform_name": "Linux",
                    "os_version": "Ubuntu 24.04",
                    "status": "normal",
                    "service_provider": "AWS_EC2",
                    "service_provider_account_id": "123456789012",
                    "instance_id": f"i-cs{idx:015x}",
                    "tags": [
                        "SensorGroupingTags/env/prod",
                        "SensorGroupingTags/owner/sec-ops",
                        "SensorGroupingTags/criticality/high",
                    ],
                }
                for idx in range(count)
            ]
        }
        path.write_text(json.dumps(payload, separators=(",", ":"), allow_nan=False), encoding="utf-8")
        return path

    if source == "csv":
        path = out_dir / "generic_assets.csv"
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["id", "hostname", "ip", "internet_facing", "criticality", "owner", "env", "tags"])
            for idx in range(count):
                writer.writerow(
                    [
                        f"csv-asset-{idx:05d}",
                        f"csv-host-{idx:05d}.example.invalid",
                        _test_net_ip(idx),
                        "true" if idx % 3 == 0 else "false",
                        "high" if idx % 2 == 0 else "medium",
                        "platform-sec",
                        "prod",
                        "tier=app",
                    ]
                )
        return path

    if source == "nmap-xml":
        path = out_dir / "nmap_inventory.xml"
        with path.open("w", encoding="utf-8", buffering=1024 * 1024) as fh:
            fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
            fh.write('<nmaprun scanner="nmap" args="nmap -sV" start="1763201400" version="7.95">\n')
            buf: List[str] = []
            for idx in range(count):
                ip = _test_net_ip(idx)
                host = f"nmap-inv-{idx:05d}.example.invalid"
                buf.append(
                    '  <host starttime="1763201401" endtime="1763201402">\n'
                    '    <status state="up" reason="syn-ack"/>\n'
                    f'    <address addr="{ip}" addrtype="ipv4"/>\n'
                    f'    <hostnames><hostname name="{host}" type="PTR"/></hostnames>\n'
                    '    <ports><port protocol="tcp" portid="443">'
                    '<state state="open" reason="syn-ack"/>'
                    '<service name="https" version="1.24"/></port></ports>\n'
                    "  </host>\n"
                )
                if len(buf) >= 1000:
                    fh.write("".join(buf))
                    buf.clear()
            if buf:
                fh.write("".join(buf))
            fh.write("</nmaprun>\n")
        return path

    raise ValueError(f"Unsupported CMDB benchmark source: {source!r}")


def run_section4_cmdb_compilers(*, cmdb_records: int) -> List[Dict[str, Any]]:
    validator = Draft202012Validator(_load_schema("assets.schema.json"))
    results: List[Dict[str, Any]] = []

    for src in _CMDB_SOURCES:
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"vpp_s4_{src}_"))
        try:
            ctx = _make_bench_ctx(tmp_dir, None, f"s4-{src}", profile="bod-26-04")
            inv_path = _write_cmdb_source_file(src, tmp_dir, cmdb_records)
            input_bytes = int(inv_path.stat().st_size)

            auto_res = compile_inventory_sources([inv_path], source="auto", pfh=ctx.pfh)
            auto_by_src = list(((auto_res.get("stats") or {}).get("by_source") or {}).keys())
            auto_detected_source = (
                str(auto_by_src[0]) if len(auto_by_src) == 1 else ",".join(sorted(str(x) for x in auto_by_src))
            )
            auto_detect_matched = auto_detected_source == src
            if not auto_detect_matched:
                raise RuntimeError(
                    f"Section 4 auto-detect mismatch for {src}: detected {auto_detected_source!r}."
                )

            t_cmp0 = time.perf_counter()
            explicit_res = compile_inventory_sources([inv_path], source=src, pfh=ctx.pfh)
            compile_sec = max(time.perf_counter() - t_cmp0, 1e-6)
            compile_ms = compile_sec * 1000.0

            compiled_rules = explicit_res.get("rules") or []
            compiled_rules_out = len(compiled_rules)
            if compiled_rules_out != cmdb_records:
                raise RuntimeError(
                    f"Section 4 rule count mismatch for {src}: expected={cmdb_records}, compiled={compiled_rules_out}."
                )

            schema_errors = list(validator.iter_errors({"version": "v2", "rules": compiled_rules}))
            schema_valid = len(schema_errors) == 0
            if not schema_valid:
                raise RuntimeError(
                    f"Section 4 schema validation failed for {src}: {schema_errors[0].message}"
                )

            results.append(
                {
                    "source": src,
                    "auto_detected_source": auto_detected_source,
                    "auto_detect_matched": True,
                    "input_bytes": input_bytes,
                    "records_in": int(cmdb_records),
                    "compiled_rules_out": compiled_rules_out,
                    "compile_ms": round(compile_ms, 3),
                    "records_per_sec": round(float(cmdb_records) / compile_sec, 2),
                    "schema_valid": True,
                }
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return results


# ---------------------------------------------------------------------------
# Markdown Renderer & Top-Level Orchestrator
# ---------------------------------------------------------------------------


def render_markdown_summary(payload: Mapping[str, Any]) -> str:
    env = payload["environment"]
    s1 = payload["finding_sources"]
    s2 = payload["cross_scanner_fusion"]
    s3 = payload["governance_and_intel_overlays"]
    s4 = payload["cmdb_compilers"]

    lines: List[str] = [
        "# VulnParse-Pin Per-Scanner & Per-Source Benchmark Report",
        "",
        "## Environment",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| VulnParse-Pin Version | `{env['vpp_version']}` |",
        f"| Python | `{env['python_version']}` |",
        f"| Platform | `{env['platform_system']} ({env['machine_arch']})` |",
        f"| CPUs / RAM (GiB) | `{env['cpu_count']}` / `{env['ram_gib_rounded']}` |",
        f"| Seed | `{env['seed']}` |",
        f"| Rows per Finding Source | `{env['rows_per_source']:,}` |",
        f"| Records per CMDB Source | `{env['cmdb_records']:,}` |",
        "",
        "## Section 1: Finding Format Parsers (11 Streams Across 9 Formats)",
        "",
        "| Source ID | Detected Format | Input (Bytes) | Ingested / Expected | Completeness | Detect (ms) | Parse (s) | DuckDB (s) | Total (s) | Findings/s | MiB/s | Unique | Correlated Assets | Modes | Signal Reliability | RSS Delta (MiB) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: |",
    ]
    for r in s1:
        modes_str = ", ".join(r["detection_modes_observed"])
        sr = r["signal_reliability_range"]
        sr_str = f"{sr['min']:.2f}..{sr['max']:.2f}"
        lines.append(
            f"| `{r['source_id']}` | `{r['detected_format']}` | {r['input_bytes']:,} | "
            f"{r['raw_findings_ingested']:,} / {r['raw_findings_expected']:,} | "
            f"{r['extraction_completeness']:.4f} | {r['schema_detect_ms']:.3f} | "
            f"{r['parse_normalize_sec']:.4f} | {r['duckdb_ingest_sec']:.4f} | "
            f"{r['total_ingest_sec']:.4f} | {r['findings_per_sec']:,.2f} | "
            f"{r['mib_per_sec']:.3f} | {r['unique_findings']:,} | "
            f"{r['correlated_assets']:,} | `{modes_str}` | `{sr_str}` | {r['rss_delta_mib']:.3f} |"
        )

    lines.extend(
        [
            "",
            "## Section 2: Cross-Scanner + Cloud OCSF 9-Format Multi-Source Fusion",
            "",
            "| Formats Fused | Raw Total | Unique | Deduplicated | Compression (%) | False Merges | Cloud Correlated | Cloud Accuracy | Ingest (s) | Pipeline+Checkpoint (s) | WAL After (B) |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            f"| {s2['formats_fused']} | {s2['raw_findings_total']:,} | {s2['unique_findings']:,} | "
            f"{s2['deduplicated_findings']:,} | {s2['dedup_compression_pct']:.2f}% | "
            f"{s2['false_merges']} ({s2['false_merge_rate']:.4f}) | {s2['cloud_assets_correlated']} | "
            f"{s2['cloud_correlation_accuracy']:.4f} | {s2['ingest_sec']:.4f} | "
            f"{s2['pipeline_sec']:.4f} | {s2['checkpoint_wal_bytes_after']} |",
            "",
            "## Section 3: Governance, VEX & Extended Threat-Intel Overlays",
            "",
            "| Overlay Source | Count | Primary Timing (ms) | Throughput (/s) | Verification |",
            "| --- | ---: | ---: | ---: | --- |",
            f"| `openvex-0.2.0` | {s3['openvex-0.2.0']['statements_count']:,} | "
            f"{s3['openvex-0.2.0']['load_ms']:.3f} | {s3['openvex-0.2.0']['statements_per_sec']:,.2f} | "
            f"conflict_overrides_verified={s3['openvex-0.2.0']['conflict_overrides_verified']} |",
            f"| `cyclonedx-vex-1.5` | {s3['cyclonedx-vex-1.5']['statements_count']:,} | "
            f"{s3['cyclonedx-vex-1.5']['load_ms']:.3f} | {s3['cyclonedx-vex-1.5']['statements_per_sec']:,.2f} | "
            "purl_bom_match=True |",
            f"| `gitops-overlays` | {s3['gitops-overlays']['fragments_count']:,} ({s3['gitops-overlays']['rules_and_decisions_loaded']:,} entries) | "
            f"{s3['gitops-overlays']['load_ms']:.3f} | {s3['gitops-overlays']['fragments_per_sec']:,.2f} | "
            f"conflict_detection_verified={s3['gitops-overlays']['conflict_detection_verified']} |",
            f"| `vulncheck-euvd-sqlite` | {s3['vulncheck-euvd-sqlite']['records_count']:,} | "
            f"build={s3['vulncheck-euvd-sqlite']['build_and_sign_ms']:.3f} / lookup={s3['vulncheck-euvd-sqlite']['verify_and_lookup_ms']:.3f} | "
            f"{s3['vulncheck-euvd-sqlite']['lookups_per_sec']:,.2f} | "
            f"hmac_verified={s3['vulncheck-euvd-sqlite']['hmac_verified']} |",
            "",
            "## Section 4: CMDB & Cloud Inventory Compilers (11 Sources)",
            "",
            "| Source | Auto-Detected | Input (Bytes) | Records In | Rules Out | Compile (ms) | Records/s | Schema Valid |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
        ]
    )
    for row in s4:
        lines.append(
            f"| `{row['source']}` | `{row['auto_detected_source']}` | {row['input_bytes']:,} | "
            f"{row['records_in']:,} | {row['compiled_rules_out']:,} | {row['compile_ms']:.3f} | "
            f"{row['records_per_sec']:,.2f} | {row['schema_valid']} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_per_source_benchmarks(
    *,
    rows_per_source: int = 5000,
    cmdb_records: int = 2000,
    vex_statements: int = 500,
    gitops_fragments: int = 100,
    intel_records: int = 5000,
    seed: int = 20260220,
    batch_size: int = 2000,
) -> Dict[str, Any]:
    for name, val in (
        ("rows_per_source", rows_per_source),
        ("cmdb_records", cmdb_records),
        ("vex_statements", vex_statements),
        ("gitops_fragments", gitops_fragments),
        ("intel_records", intel_records),
        ("batch_size", batch_size),
    ):
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ValueError(f"{name} must be a positive integer (>= 1), got {val!r}.")

    payload: Dict[str, Any] = {
        "schema_version": "1.0",
        "environment": _collect_environment(
            seed=seed,
            rows_per_source=rows_per_source,
            cmdb_records=cmdb_records,
        ),
        "finding_sources": run_section1_finding_sources(
            rows_per_source=rows_per_source,
            batch_size=batch_size,
            seed=seed,
        ),
        "cross_scanner_fusion": run_section2_cross_scanner_fusion(
            rows_per_source=rows_per_source,
            batch_size=batch_size,
            seed=seed,
        ),
        "governance_and_intel_overlays": run_section3_governance_and_intel(
            vex_statements=vex_statements,
            gitops_fragments=gitops_fragments,
            intel_records=intel_records,
            seed=seed,
        ),
        "cmdb_compilers": run_section4_cmdb_compilers(cmdb_records=cmdb_records),
    }
    _ensure_finite_payload(payload)
    return payload


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Deterministic offline per-scanner / per-source benchmark harness for VulnParse-Pin.",
    )
    parser.add_argument(
        "--rows-per-source",
        type=int,
        default=5000,
        help="Raw findings generated per scanner format stream (default: 5000).",
    )
    parser.add_argument(
        "--cmdb-records",
        type=int,
        default=2000,
        help="Asset records generated per CMDB/cloud inventory compiler source (default: 2000).",
    )
    parser.add_argument(
        "--vex-statements",
        type=int,
        default=500,
        help="VEX statements generated per VEX format benchmark (default: 500).",
    )
    parser.add_argument(
        "--gitops-fragments",
        type=int,
        default=100,
        help="YAML fragments split across assets.d/ and decisions.d/ (default: 100).",
    )
    parser.add_argument(
        "--intel-records",
        type=int,
        default=5000,
        help="CVE records generated in signed VulnCheck KEV++ + ENISA EUVD SQLite cache (default: 5000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=20260220,
        help="Deterministic PRNG seed (default: 20260220).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=2000,
        help="Parser batch size for streaming DuckDB ingestion (default: 2000).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional output path for strict UTF-8 JSON report (mode 0o644).",
    )
    parser.add_argument(
        "--markdown-out",
        type=Path,
        default=None,
        help="Optional output path for Markdown summary tables (mode 0o644).",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    payload = run_per_source_benchmarks(
        rows_per_source=args.rows_per_source,
        cmdb_records=args.cmdb_records,
        vex_statements=args.vex_statements,
        gitops_fragments=args.gitops_fragments,
        intel_records=args.intel_records,
        seed=args.seed,
        batch_size=args.batch_size,
    )
    json_text = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    md_text = render_markdown_summary(payload)

    if args.json_out is not None:
        _atomic_write_text(args.json_out, json_text, label="benchmark JSON report")
    if args.markdown_out is not None:
        _atomic_write_text(args.markdown_out, md_text, label="benchmark Markdown report")

    if args.json_out is None and args.markdown_out is None:
        sys.stdout.write(md_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
