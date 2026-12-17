# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit & adversarial test suite for Enterprise CMDB adapters and snapshot fetcher."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import sys
import threading
from types import ModuleType
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import pytest
from jsonschema import Draft202012Validator

from vulnparse_pin.core.assets_context import AssetContextMatcher, _load_schema
from vulnparse_pin.core.inventory_compiler import (
    SUPPORTED_INVENTORY_SOURCES,
    compile_inventory_sources,
    merge_compiled_rules,
    write_assets_yaml,
)


_REPO_ROOT = Path(__file__).resolve().parents[1]
_PULL_SCRIPT_PATH = _REPO_ROOT / "scripts" / "pull_cmdb_snapshot.py"


def _load_pull_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pull_cmdb_snapshot", _PULL_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class _FakePeerSocket:
    """Wrap a local socketpair endpoint while presenting a controlled peer IP to getpeername()."""

    def __init__(self, sock: socket.socket, peer_ip: str, peer_port: int) -> None:
        self._sock = sock
        self._peer_ip = peer_ip
        self._peer_port = peer_port

    def getpeername(self) -> Tuple[str, int]:
        return (self._peer_ip, self._peer_port)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _PassThroughSSLContext:
    """Test SSLContext stand-in that records SNI server_hostname and returns the paired socket."""

    def __init__(self) -> None:
        self.sni_hosts: List[str] = []
        # Python 3.11 http.client.HTTPSConnection.__init__ inspects verify_mode and check_hostname.
        self.verify_mode = ssl.CERT_REQUIRED
        self.check_hostname = True

    def wrap_socket(self, sock: Any, *, server_hostname: Optional[str] = None) -> Any:
        if server_hostname is not None:
            self.sni_hosts.append(server_hostname)
        return sock


def _make_scripted_https_harness(
    responses: Sequence[bytes],
    *,
    peer_ip_override: Optional[str] = None,
) -> Tuple[
    Callable[..., Any],
    _PassThroughSSLContext,
    List[Dict[str, Any]],
    List[Tuple[str, int]],
]:
    """
    Create an offline socketpair-backed dialer + passthrough SSL context that serves
    scripted raw HTTP/1.1 responses through real `http.client.HTTPSConnection`.
    """
    resp_queue = list(responses)
    captured_requests: List[Dict[str, Any]] = []
    dialed_targets: List[Tuple[str, int]] = []
    ssl_ctx = _PassThroughSSLContext()
    threads: List[threading.Thread] = []

    def _dialer(ip_lit: str, port: int, timeout: Any, _source_address: Any = None) -> Any:
        dialed_targets.append((ip_lit, port))
        client_sock, server_sock = socket.socketpair()
        if timeout is not None and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
            client_sock.settimeout(float(timeout))
            server_sock.settimeout(float(timeout))

        raw_response = resp_queue.pop(0) if resp_queue else b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"

        def _serve_once() -> None:
            try:
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    chunk = server_sock.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                head_bytes, rest = (bytes(buf).split(b"\r\n\r\n", 1) if b"\r\n\r\n" in buf else (bytes(buf), b""))
                head_lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
                req_line = head_lines[0] if head_lines else ""
                hdrs: Dict[str, str] = {}
                for ln in head_lines[1:]:
                    if ":" in ln:
                        hk, hv = ln.split(":", 1)
                        hdrs[hk.strip().lower()] = hv.strip()
                cl_len = int(hdrs.get("content-length", "0") or "0")
                body_buf = bytearray(rest)
                while len(body_buf) < cl_len:
                    chunk = server_sock.recv(min(4096, cl_len - len(body_buf)))
                    if not chunk:
                        break
                    body_buf.extend(chunk)
                captured_requests.append(
                    {
                        "request_line": req_line,
                        "headers": hdrs,
                        "body": bytes(body_buf),
                    }
                )
                server_sock.sendall(raw_response)
            except OSError:
                pass
            finally:
                try:
                    server_sock.close()
                except OSError:
                    pass

        t = threading.Thread(target=_serve_once, daemon=True)
        t.start()
        threads.append(t)
        return _FakePeerSocket(client_sock, peer_ip_override or ip_lit, port)

    return _dialer, ssl_ctx, captured_requests, dialed_targets


def _http_response(
    status: int,
    reason: str,
    body: bytes = b"",
    *,
    headers: Optional[Dict[str, str]] = None,
    include_content_length: bool = True,
) -> bytes:
    lines = [f"HTTP/1.1 {status} {reason}"]
    hdrs = dict(headers or {})
    if include_content_length and "Content-Length" not in hdrs:
        hdrs["Content-Length"] = str(len(body))
    hdrs.setdefault("Connection", "close")
    for k, v in hdrs.items():
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def _write_four_cmdb_fixtures(tmp_path: Path) -> Dict[str, Path]:
    snow_path = tmp_path / "servicenow_cmdb.json"
    snow_path.write_text(
        json.dumps(
            {
                "result": [
                    {
                        "sys_id": "a1b2c3d4e5f60001",
                        "sys_class_name": "cmdb_ci_server",
                        "name": "payments-api",
                        "host_name": "payments-api",
                        "fqdn": "payments-api.prod.acme.test",
                        "dns_domain": "prod.acme.test",
                        "ip_address": "10.10.1.15",
                        "u_internet_facing": "true",
                        "busines_criticality": "1 - most critical",
                        "owned_by": {"display_value": "Alice Security", "value": "u_alice"},
                        "support_group": {"display_value": "Payments SRE", "value": "g_pay"},
                        "os": "Red Hat Enterprise Linux",
                        "os_version": "9.3",
                        "environment": "Production",
                        "location": {"display_value": "US-East-DC1", "value": "loc_1"},
                    },
                    {
                        "sys_id": "a1b2c3d4e5f60002",
                        "sys_class_name": "cmdb_ci_vm_instance",
                        "name": "ledger-db",
                        "dns_domain": "corp.acme.test",
                        "ip_address": "10.10.2.20",
                        "internet_facing": False,
                        "business_criticality": "2 - somewhat critical",
                        "owned_by": {"display_value": "", "value": ""},
                        "support_group": {"display_value": "Database Ops", "value": "g_db"},
                        "os": "Ubuntu 22.04",
                        "environment": "prod",
                        "location": "US-West",
                        "object_id": "i-0snowvm1234567890",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    qualys_xml_path = tmp_path / "qualys_csam.xml"
    qualys_xml_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<ServiceResponse>
  <responseCode>SUCCESS</responseCode>
  <count>1</count>
  <data>
    <HostAsset>
      <id>900101</id>
      <name>edge-gw.acme.test</name>
      <dnsHostName>edge-gw.acme.test</dnsHostName>
      <fqdn>edge-gw.acme.test</fqdn>
      <address>10.20.1.10</address>
      <os>Amazon Linux 2023</os>
      <cloudProvider>AWS</cloudProvider>
      <ec2InstanceId>i-0qualysxml1234567</ec2InstanceId>
      <cloudResourceId>arn:aws:ec2:us-east-1:123456789012:instance/i-0qualysxml1234567</cloudResourceId>
      <networkInterface>
        <list>
          <HostAssetInterface>
            <address>10.20.1.10</address>
            <macAddress>00:11:22:33:44:55</macAddress>
          </HostAssetInterface>
          <HostAssetInterface>
            <address>203.0.113.45</address>
          </HostAssetInterface>
        </list>
      </networkInterface>
      <tags>
        <list>
          <TagSimple><name>Internet-Facing</name></TagSimple>
          <TagSimple><name>Criticality:Critical</name></TagSimple>
          <TagSimple><name>Env:Prod</name></TagSimple>
          <TagSimple><name>Owner:Edge-Platform</name></TagSimple>
        </list>
      </tags>
    </HostAsset>
  </data>
</ServiceResponse>
""",
        encoding="utf-8",
    )

    qualys_json_path = tmp_path / "qualys_csam.json"
    qualys_json_path.write_text(
        json.dumps(
            {
                "ServiceResponse": {
                    "responseCode": "SUCCESS",
                    "count": 1,
                    "data": [
                        {
                            "HostAsset": {
                                "id": 900202,
                                "name": "internal-worker.acme.test",
                                "dnsHostName": "internal-worker.acme.test",
                                "address": "10.20.5.30",
                                "os": "Debian 12",
                                "cloudProvider": "GCP",
                                "cloudResourceId": "//compute.googleapis.com/projects/acme/zones/us-central1-a/instances/internal-worker",
                                "networkInterface": {
                                    "list": [
                                        {"HostAssetInterface": {"address": "10.20.5.30"}},
                                        {"HostAssetInterface": {"address": "10.20.5.31"}},
                                    ]
                                },
                                "tags": {
                                    "list": [
                                        {"TagSimple": {"name": "Internal"}},
                                        {"TagSimple": {"name": "Criticality:High"}},
                                        {"TagSimple": {"name": "Env:Staging"}},
                                    ]
                                },
                            }
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    cs_json_path = tmp_path / "crowdstrike_hosts.json"
    cs_json_path.write_text(
        json.dumps(
            {
                "meta": {"query_time": 0.01},
                "resources": [
                    {
                        "device_id": "csdev001122334455",
                        "hostname": "bastion-01",
                        "machine_domain": "cloud.acme.test",
                        "local_ip": "10.30.1.10",
                        "external_ip": "198.51.100.77",
                        "platform_name": "Linux",
                        "os_version": "Ubuntu 24.04",
                        "service_provider": "AWS_EC2",
                        "service_provider_account_id": "123456789012",
                        "instance_id": "i-0csbastion1234567",
                        "zone_group": "us-west-2a",
                        "ou": ["Cloud", "Edge"],
                        "site_name": "aws-us-west-2",
                        "tags": [
                            "SensorGroupingTags/Prod",
                            "FalconGroupingTags/Criticality=Critical",
                            "FalconGroupingTags/Owner:Cloud-Sec",
                        ],
                    }
                ],
                "errors": [],
            }
        ),
        encoding="utf-8",
    )

    return {
        "servicenow-json": snow_path,
        "qualys-asset-xml": qualys_xml_path,
        "qualys-asset-json": qualys_json_path,
        "crowdstrike-hosts-json": cs_json_path,
    }


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics
# ---------------------------------------------------------------------------


def test_pillar1_auto_detection_all_four_cmdb_and_existing_sources(tmp_path: Path) -> None:
    expected_sources = (
        "auto",
        "netbox-json",
        "netbox-csv",
        "aws-ec2",
        "gcp-compute",
        "azure-vm",
        "csv",
        "nmap-xml",
        "servicenow-json",
        "qualys-asset-xml",
        "qualys-asset-json",
        "crowdstrike-hosts-json",
    )
    assert SUPPORTED_INVENTORY_SOURCES == expected_sources

    cmdb_fixtures = _write_four_cmdb_fixtures(tmp_path)

    # Also include existing sources to confirm zero auto-detection regression
    nb_path = tmp_path / "netbox.json"
    nb_path.write_text(
        json.dumps(
            {
                "count": 1,
                "results": [
                    {
                        "id": 7,
                        "name": "nb-core.acme.test",
                        "status": {"value": "active"},
                        "primary_ip4": {"address": "10.50.0.10/24"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    aws_path = tmp_path / "aws.json"
    aws_path.write_text(
        json.dumps(
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-0existing1234567",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.51.0.5",
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    nmap_path = tmp_path / "nmap.xml"
    nmap_path.write_text(
        '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><status state="up"/>'
        '<address addr="10.52.0.5" addrtype="ipv4"/></host></nmaprun>',
        encoding="utf-8",
    )

    # Explicit source mode for each of the 4 new formats
    for fmt, fpath in cmdb_fixtures.items():
        res = compile_inventory_sources([fpath], source=fmt)
        assert res["version"] == "v2"
        assert res["stats"]["sources_processed"] == 1
        assert res["stats"]["by_source"][fmt] == len(res["rules"])
        assert len(res["rules"]) >= 1
        for rule in res["rules"]:
            assert rule["tags"]["vpp_source"] == fmt

    # Combined auto-detection across all 4 new + 3 existing sources
    all_paths = [*cmdb_fixtures.values(), nb_path, aws_path, nmap_path]
    combined = compile_inventory_sources(all_paths, source="auto")
    assert combined["stats"]["sources_processed"] == 7
    assert set(combined["stats"]["by_source"].keys()) == {
        "servicenow-json",
        "qualys-asset-xml",
        "qualys-asset-json",
        "crowdstrike-hosts-json",
        "netbox-json",
        "aws-ec2",
        "nmap-xml",
    }

    by_id = {r["id"]: r for r in combined["rules"]}
    assert "cmdb-snow-a1b2c3d4e5f60001" in by_id
    assert "cmdb-snow-a1b2c3d4e5f60002" in by_id
    assert "cmdb-qualys-900101" in by_id
    assert "cmdb-qualys-900202" in by_id
    assert "cmdb-cs-csdev001122334455" in by_id
    assert "netbox-nb-core.acme.test" in by_id
    assert "aws-i-0existing1234567" in by_id
    assert "nmap-10.52.0.5" in by_id

    # Verify Qualys HOST_LIST_OUTPUT XML and hostAssetList JSON variants also auto-detect cleanly
    qualys_hlo = tmp_path / "qualys_hlo.xml"
    qualys_hlo.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<HOST_LIST_OUTPUT>
  <RESPONSE>
    <HOST_LIST>
      <HOST>
        <ID>7711</ID>
        <IP>10.60.1.5</IP>
        <DNS_DATA><HOSTNAME>legacy-app</HOSTNAME><DOMAIN>acme.test</DOMAIN></DNS_DATA>
        <OS>CentOS 7</OS>
        <TAGS><TAG><NAME>Criticality:Medium</NAME></TAG><TAG><NAME>Internal</NAME></TAG></TAGS>
      </HOST>
    </HOST_LIST>
  </RESPONSE>
</HOST_LIST_OUTPUT>
""",
        encoding="utf-8",
    )
    qualys_hal = tmp_path / "qualys_hal.json"
    qualys_hal.write_text(
        json.dumps(
            {
                "hostAssetList": [
                    {
                        "id": "7722",
                        "name": "hal-box.acme.test",
                        "address": "10.60.1.6",
                        "tags": [{"name": "DMZ"}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    res_variants = compile_inventory_sources([qualys_hlo, qualys_hal], source="auto")
    assert set(res_variants["stats"]["by_source"].keys()) == {"qualys-asset-xml", "qualys-asset-json"}
    v_ids = {r["id"]: r for r in res_variants["rules"]}
    assert "legacy-app.acme.test" in v_ids["cmdb-qualys-7711"]["hostnames"]
    assert v_ids["cmdb-qualys-7711"]["criticality"] == "medium"
    assert v_ids["cmdb-qualys-7711"]["internet_facing"] is False
    assert v_ids["cmdb-qualys-7722"]["internet_facing"] is True


def test_pillar1_pull_cmdb_snapshot_missing_env_vars_and_cli_ergonomics(tmp_path: Path) -> None:
    out_file = tmp_path / "snap.json"
    clean_env = {"PATH": os.environ.get("PATH", "")}

    cases = [
        ("servicenow", "https://acme.service-now.com", "SERVICENOW_TOKEN"),
        ("qualys", "https://qualysapi.qualys.com", "QUALYS_USERNAME"),
        ("crowdstrike", "https://api.crowdstrike.com", "CROWDSTRIKE_CLIENT_ID"),
    ]
    for provider, base_url, expected_hint in cases:
        proc = subprocess.run(
            [
                sys.executable,
                str(_PULL_SCRIPT_PATH),
                "--provider",
                provider,
                "--base-url",
                base_url,
                "--output",
                str(out_file),
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert expected_hint in proc.stderr
        assert not out_file.exists()

    # Partial ServiceNow credentials (user without password) also fails closed clearly
    mod = _load_pull_module()
    with pytest.raises(ValueError, match="SERVICENOW_TOKEN"):
        mod.fetch_servicenow_snapshot(
            "https://acme.service-now.com",
            environ={"SERVICENOW_USER": "svc_reader"},
        )

    # CLI refuses credential flags (must never accept passwords/tokens on CLI)
    proc_flag = subprocess.run(
        [
            sys.executable,
            str(_PULL_SCRIPT_PATH),
            "--provider",
            "servicenow",
            "--base-url",
            "https://acme.service-now.com",
            "--output",
            str(out_file),
            "--password",
            "supersecret",
        ],
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_flag.returncode == 2
    assert "unrecognized arguments" in proc_flag.stderr


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ---------------------------------------------------------------------------


def test_pillar2_empty_exports_and_inactive_records(tmp_path: Path) -> None:
    empty_files = {
        "servicenow-json": tmp_path / "empty_snow.json",
        "qualys-asset-xml": tmp_path / "empty_qualys.xml",
        "qualys-asset-json": tmp_path / "empty_qualys.json",
        "crowdstrike-hosts-json": tmp_path / "empty_cs.json",
    }
    empty_files["servicenow-json"].write_text('{"result": []}', encoding="utf-8")
    empty_files["qualys-asset-xml"].write_text(
        '<?xml version="1.0"?><ServiceResponse><responseCode>SUCCESS</responseCode><count>0</count><data/></ServiceResponse>',
        encoding="utf-8",
    )
    empty_files["qualys-asset-json"].write_text(
        '{"ServiceResponse": {"responseCode": "SUCCESS", "count": 0, "data": []}}',
        encoding="utf-8",
    )
    empty_files["crowdstrike-hosts-json"].write_text('{"resources": [], "errors": []}', encoding="utf-8")

    # Auto-detect and explicit modes both return 0 rules cleanly for all 4 empty exports
    for fmt, fpath in empty_files.items():
        res_explicit = compile_inventory_sources([fpath], source=fmt)
        assert res_explicit["rules"] == []
        assert res_explicit["stats"]["rules_compiled"] == 0
        res_auto = compile_inventory_sources([fpath], source="auto")
        assert res_auto["rules"] == []
        assert fmt in res_auto["stats"]["by_source"]

    # Empty HOST_LIST_OUTPUT XML & empty hostAssetList JSON
    empty_hlo = tmp_path / "empty_hlo.xml"
    empty_hlo.write_text('<?xml version="1.0"?><HOST_LIST_OUTPUT><RESPONSE><HOST_LIST/></RESPONSE></HOST_LIST_OUTPUT>', encoding="utf-8")
    empty_hal = tmp_path / "empty_hal.json"
    empty_hal.write_text('{"hostAssetList": []}', encoding="utf-8")
    res_extra_empty = compile_inventory_sources([empty_hlo, empty_hal], source="auto")
    assert res_extra_empty["rules"] == []

    # Inactive records skipped by default, included when include_inactive=True
    inactive_snow = tmp_path / "inactive_snow.json"
    inactive_snow.write_text(
        json.dumps(
            {
                "result": [
                    {
                        "sys_id": "snow-retired-1",
                        "name": "old-srv.acme.test",
                        "ip_address": "10.1.1.1",
                        "install_status": {"value": "7", "display_value": "Retired"},
                    },
                    {
                        "sys_id": "snow-nonop-2",
                        "name": "broken-srv.acme.test",
                        "ip_address": "10.1.1.2",
                        "operational_status": {"value": "2", "display_value": "Non-Operational"},
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    inactive_cs = tmp_path / "inactive_cs.json"
    inactive_cs.write_text(
        json.dumps(
            {
                "resources": [
                    {"device_id": "cs-offline-1", "hostname": "dead-box", "local_ip": "10.1.1.3", "status": "offline"},
                    {"device_id": "cs-contained-2", "hostname": "quarantined-box", "local_ip": "10.1.1.4", "status": "contained"},
                ]
            }
        ),
        encoding="utf-8",
    )
    res_def = compile_inventory_sources([inactive_snow, inactive_cs], source="auto")
    assert res_def["stats"]["skipped_inactive"] == 3
    # Contained CrowdStrike host MUST NOT be skipped!
    assert [r["id"] for r in res_def["rules"]] == ["cmdb-cs-cs-contained-2"]

    res_inc = compile_inventory_sources([inactive_snow, inactive_cs], source="auto", include_inactive=True)
    assert res_inc["stats"]["skipped_inactive"] == 0
    assert len(res_inc["rules"]) == 4


def test_pillar2_servicenow_ref_dicts_criticality_typo_and_dns_domain(tmp_path: Path) -> None:
    snow_path = tmp_path / "snow_tiers.json"
    snow_path.write_text(
        json.dumps(
            [
                {
                    "sys_id": {"value": "sn-tier1", "display_value": "sn-tier1"},
                    "sys_class_name": "cmdb_ci_server",
                    "host_name": "app01",
                    "dns_domain": "prod.example.internal",
                    "ip_address": "10.80.1.1",
                    "busines_criticality": {"display_value": "1 - Most Critical", "value": "1 - most critical"},
                    "owned_by": {"display_value": "Platform Team", "value": "uid_1"},
                    "u_internet_facing": {"value": "true", "display_value": "true"},
                    "environment": {"display_value": "prod", "value": "prod"},
                    "location": {"display_value": "DC-East", "value": "loc_e"},
                    "tags": ["criticality=low", "owner=wrong-team", "internet_facing=false"],
                },
                {
                    "sys_id": "sn-tier2",
                    "name": "app02.example.internal",
                    "ip_address": "10.80.1.2",
                    "business_criticality": "2",
                    "support_group": {"display_value": "Core Ops", "value": "grp_2"},
                    "internet_facing": "false",
                    "environment": "Edge",
                },
                {
                    "sys_id": "sn-tier3",
                    "name": "app03.example.internal",
                    "ip_address": "10.80.1.3",
                    "busines_criticality": "3 - less critical",
                    "owned_by": "bob@acme.test",
                },
                {
                    "sys_id": "sn-tier4",
                    "name": "app04.example.internal",
                    "ip_address": "10.80.1.4",
                    "business_criticality": "4 - not critical",
                },
            ]
        ),
        encoding="utf-8",
    )

    res = compile_inventory_sources([snow_path], source="auto")
    by_id = {r["id"]: r for r in res["rules"]}
    assert by_id["cmdb-snow-sn-tier1"]["criticality"] == "critical"
    assert by_id["cmdb-snow-sn-tier1"]["owner"] == "Platform Team"
    assert by_id["cmdb-snow-sn-tier1"]["internet_facing"] is True
    assert "app01.prod.example.internal" in by_id["cmdb-snow-sn-tier1"]["hostnames"]
    assert by_id["cmdb-snow-sn-tier1"]["tags"]["servicenow_location"] == "DC-East"
    assert by_id["cmdb-snow-sn-tier1"]["env"] == ["prod"]

    assert by_id["cmdb-snow-sn-tier2"]["criticality"] == "high"
    assert by_id["cmdb-snow-sn-tier2"]["owner"] == "Core Ops"
    assert by_id["cmdb-snow-sn-tier2"]["internet_facing"] is False

    assert by_id["cmdb-snow-sn-tier3"]["criticality"] == "medium"
    assert by_id["cmdb-snow-sn-tier3"]["owner"] == "bob@acme.test"
    assert by_id["cmdb-snow-sn-tier3"]["internet_facing"] is None

    assert by_id["cmdb-snow-sn-tier4"]["criticality"] == "low"


def test_pillar2_qualys_multi_nic_and_xml_json_parity(tmp_path: Path) -> None:
    q_xml = tmp_path / "q_multi.xml"
    q_xml.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<ServiceResponse>
  <data>
    <HostAsset>
      <id>55501</id>
      <name>multi-nic.acme.test</name>
      <dnsHostName>multi-nic.acme.test</dnsHostName>
      <address>10.90.1.10</address>
      <os>Ubuntu 22.04 LTS</os>
      <cloudProvider>AWS</cloudProvider>
      <ec2InstanceId>i-0multinic12345678</ec2InstanceId>
      <cloudResourceId>arn:aws:ec2:us-east-1:111122223333:instance/i-0multinic12345678</cloudResourceId>
      <networkInterface>
        <list>
          <HostAssetInterface><address>10.90.1.10</address><macAddress>aa:bb:cc:dd:ee:01</macAddress></HostAssetInterface>
          <HostAssetInterface><address>10.90.2.20</address></HostAssetInterface>
          <HostAssetInterface><address>fd00:10:90::10</address></HostAssetInterface>
        </list>
      </networkInterface>
      <tags>
        <list>
          <TagSimple><name>Criticality:High</name></TagSimple>
          <TagSimple><name>Env:Prod</name></TagSimple>
          <TagSimple><name>Internal</name></TagSimple>
        </list>
      </tags>
      <openPort>
        <list>
          <HostAssetOpenPort><port>8080</port><state>down</state></HostAssetOpenPort>
        </list>
      </openPort>
    </HostAsset>
    <HostAsset>
      <id>55599</id>
      <dnsHostName>terminated-ec2.acme.test</dnsHostName>
      <address>10.90.9.9</address>
      <sourceInfo>
        <list>
          <Ec2AssetSourceSimple><instanceId>i-0term999</instanceId><instanceState>TERMINATED</instanceState></Ec2AssetSourceSimple>
        </list>
      </sourceInfo>
    </HostAsset>
  </data>
</ServiceResponse>
""",
        encoding="utf-8",
    )

    q_json = tmp_path / "q_multi.json"
    q_json.write_text(
        json.dumps(
            {
                "ServiceResponse": {
                    "data": [
                        {
                            "HostAsset": {
                                "id": 55501,
                                "name": "multi-nic.acme.test",
                                "dnsHostName": "multi-nic.acme.test",
                                "address": "10.90.1.10",
                                "os": "Ubuntu 22.04 LTS",
                                "cloudProvider": "AWS",
                                "ec2InstanceId": "i-0multinic12345678",
                                "cloudResourceId": "arn:aws:ec2:us-east-1:111122223333:instance/i-0multinic12345678",
                                "networkInterface": {
                                    "list": [
                                        {"HostAssetInterface": {"address": "10.90.1.10", "macAddress": "aa:bb:cc:dd:ee:01"}},
                                        {"HostAssetInterface": {"address": "10.90.2.20"}},
                                        {"HostAssetInterface": {"address": "fd00:10:90::10"}},
                                    ]
                                },
                                "tags": {
                                    "list": [
                                        {"TagSimple": {"name": "Criticality:High"}},
                                        {"TagSimple": {"name": "Env:Prod"}},
                                        {"TagSimple": {"name": "Internal"}},
                                    ]
                                },
                            }
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    r_xml_res = compile_inventory_sources([q_xml], source="auto")
    assert r_xml_res["stats"]["skipped_inactive"] == 1
    assert len(r_xml_res["rules"]) == 1
    r_xml = r_xml_res["rules"][0]
    r_json = compile_inventory_sources([q_json], source="auto")["rules"][0]

    assert r_xml["id"] == r_json["id"] == "cmdb-qualys-55501"
    assert r_xml["cidrs"] == r_json["cidrs"] == ["10.90.1.10/32", "10.90.2.20/32", "fd00:10:90::10/128"]
    assert r_xml["hostnames"] == r_json["hostnames"] == ["multi-nic.acme.test"]
    assert r_xml["aliases"] == r_json["aliases"]
    assert "i-0multinic12345678" in r_xml["aliases"]
    assert r_xml["criticality"] == r_json["criticality"] == "high"
    assert r_xml["internet_facing"] is False
    assert r_json["internet_facing"] is False
    assert r_xml["env"] == r_json["env"] == ["Prod"]
    assert r_xml["tags"]["vpp_source"] == "qualys-asset-xml"
    assert r_json["tags"]["vpp_source"] == "qualys-asset-json"
    xml_tags_no_src = {k: v for k, v in r_xml["tags"].items() if k != "vpp_source"}
    json_tags_no_src = {k: v for k, v in r_json["tags"].items() if k != "vpp_source"}
    assert xml_tags_no_src == json_tags_no_src

    # Single-object dict wrapper quirk in Qualys XML-to-JSON exports (list is a dict instead of array)
    q_single = tmp_path / "q_single_dict.json"
    q_single.write_text(
        json.dumps(
            {
                "ServiceResponse": {
                    "data": {
                        "HostAsset": {
                            "id": "55502",
                            "dnsHostName": "single-nic.acme.test",
                            "networkInterface": {"list": {"HostAssetInterface": {"address": "10.90.3.30"}}},
                            "tags": {"list": {"TagSimple": {"name": "DMZ"}}},
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    r_single = compile_inventory_sources([q_single], source="auto")["rules"][0]
    assert r_single["id"] == "cmdb-qualys-55502"
    assert r_single["cidrs"] == ["10.90.3.30/32"]
    assert r_single["internet_facing"] is True


def test_pillar2_crowdstrike_external_ip_cgnat_overrides_and_tags(tmp_path: Path) -> None:
    cs_path = tmp_path / "cs_exposure.json"
    cs_path.write_text(
        json.dumps(
            {
                "resources": [
                    {
                        "device_id": "cs-pub",
                        "hostname": "pub-edge",
                        "machine_domain": "acme.test",
                        "local_ip": "10.1.0.10",
                        "external_ip": "54.239.28.85",
                        "platform_name": "Linux",
                        "os_version": "RHEL 9",
                    },
                    {
                        "device_id": "cs-priv-ext",
                        "hostname": "relay-node",
                        "local_ip": "10.1.0.11",
                        "external_ip": "10.1.0.1",
                    },
                    {
                        "device_id": "cs-cgnat-ext",
                        "hostname": "cgnat-node",
                        "local_ip": "10.1.0.12",
                        "external_ip": "100.64.5.10",
                    },
                    {
                        "device_id": "cs-nat-override-bool",
                        "hostname": "corp-laptop-01",
                        "local_ip": "10.1.0.13",
                        "external_ip": "198.51.100.99",
                        "tags": ["FalconGroupingTags/internet_facing=false", "SensorGroupingTags/Env/Prod"],
                    },
                    {
                        "device_id": "cs-nat-override-token",
                        "hostname": "corp-laptop-02",
                        "local_ip": "10.1.0.14",
                        "external_ip": "198.51.100.100",
                        "tags": ["FalconGroupingTags/Internal"],
                    },
                    {
                        "device_id": "cs-priv-dmz-tag",
                        "hostname": "dmz-proxy",
                        "local_ip": "10.1.0.15",
                        "tags": ["SensorGroupingTags/DMZ", "FalconGroupingTags/Tier0"],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    res = compile_inventory_sources([cs_path], source="auto")
    by_id = {r["id"]: r for r in res["rules"]}

    assert by_id["cmdb-cs-cs-pub"]["internet_facing"] is True
    assert "pub-edge.acme.test" in by_id["cmdb-cs-cs-pub"]["hostnames"]
    assert by_id["cmdb-cs-cs-priv-ext"]["internet_facing"] is None
    assert by_id["cmdb-cs-cs-cgnat-ext"]["internet_facing"] is None
    assert by_id["cmdb-cs-cs-nat-override-bool"]["internet_facing"] is False
    assert by_id["cmdb-cs-cs-nat-override-bool"]["env"] == ["Prod"]
    assert by_id["cmdb-cs-cs-nat-override-token"]["internet_facing"] is False
    assert by_id["cmdb-cs-cs-priv-dmz-tag"]["internet_facing"] is True
    assert by_id["cmdb-cs-cs-priv-dmz-tag"]["criticality"] == "critical"

    # Opt-in default_private_exposure=False turns ambiguous RFC1918 & CGNAT hosts to False
    res_opt = compile_inventory_sources([cs_path], source="crowdstrike-hosts-json", default_private_exposure=False)
    opt_by_id = {r["id"]: r for r in res_opt["rules"]}
    assert opt_by_id["cmdb-cs-cs-priv-ext"]["internet_facing"] is False
    assert opt_by_id["cmdb-cs-cs-cgnat-ext"]["internet_facing"] is False
    assert opt_by_id["cmdb-cs-cs-pub"]["internet_facing"] is True


def test_pillar2_deterministic_2x_compilation_and_merge_preserves_pinned(tmp_path: Path) -> None:
    fixtures = _write_four_cmdb_fixtures(tmp_path)
    paths = list(fixtures.values())

    first = compile_inventory_sources(paths, source="auto")
    second = compile_inventory_sources(paths, source="auto")
    assert first == second

    # Operator-pinned existing assets.yaml with custom overrides and an inline decision
    existing_doc: Dict[str, Any] = {
        "version": "v2",
        "defaults": {"criticality": "medium", "internet_facing": False},
        "rules": [
            {
                "id": "cmdb-snow-a1b2c3d4e5f60001",
                "aliases": ["a1b2c3d4e5f60001", "custom-snow-alias"],
                "cidrs": ["10.10.1.99/32"],
                "hostnames": ["payments-api.old.acme.test"],
                "internet_facing": False,
                "criticality": "high",
                "owner": "pinned-secops@acme.test",
                "env": ["prod", "pci"],
                "tags": {"vpp_source": "servicenow-json", "compliance": "pci-dss"},
            },
            {
                "id": "hand-authored-edge",
                "cidrs": ["203.0.113.45/32"],
                "internet_facing": True,
                "criticality": "critical",
                "owner": "manual-netops",
                "tags": {"custom_pin": "keep-me"},
            },
        ],
        "decisions": [
            {
                "id": "dec-keep-snow",
                "asset_id": "cmdb-snow-a1b2c3d4e5f60001",
                "cve_or_rule_id": "CVE-2025-1111",
                "status": "deferred",
                "rationale": "Compensating WAF control verified.",
            }
        ],
    }

    merged_1, stats_1 = merge_compiled_rules(existing_doc, first["rules"], overwrite_pinned=False)
    assert merged_1["decisions"] == existing_doc["decisions"]
    assert stats_1["preserved_hand_authored"] == 1
    assert stats_1["preserved_pinned_fields"] >= 5

    by_id = {r["id"]: r for r in merged_1["rules"]}
    # Rotated IP & hostname refreshed while operator-pinned criticality/exposure/owner/env/custom tag survived
    snow_rule = by_id["cmdb-snow-a1b2c3d4e5f60001"]
    assert snow_rule["cidrs"] == ["10.10.1.15/32"]
    assert "payments-api.prod.acme.test" in snow_rule["hostnames"]
    assert "custom-snow-alias" in snow_rule["aliases"]
    assert snow_rule["internet_facing"] is False
    assert snow_rule["criticality"] == "high"
    assert snow_rule["owner"] == "pinned-secops@acme.test"
    assert snow_rule["env"] == ["prod", "pci"]
    assert snow_rule["tags"]["compliance"] == "pci-dss"

    # Hand-authored rule merged with Qualys host by exact IP while keeping manual pin
    edge_rule = by_id["hand-authored-edge"]
    assert edge_rule["owner"] == "manual-netops"
    assert edge_rule["tags"]["custom_pin"] == "keep-me"
    assert "vpp_source" not in edge_rule["tags"]

    # Idempotent on repeated sync
    merged_2, stats_2 = merge_compiled_rules(merged_1, first["rules"], overwrite_pinned=False)
    assert merged_2 == merged_1
    assert stats_2["added"] == 0


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries
# ---------------------------------------------------------------------------


def test_pillar3_schema_validation_yaml_roundtrip_and_matcher_resolution(tmp_path: Path) -> None:
    fixtures = _write_four_cmdb_fixtures(tmp_path)
    compiled = compile_inventory_sources(list(fixtures.values()), source="auto")

    # Explicit Draft 2020-12 schema validation against assets.schema.json
    schema = _load_schema("assets.schema.json")
    Draft202012Validator(schema).validate({"version": "v2", "rules": compiled["rules"]})

    # Write YAML & reload through AssetContextMatcher
    assets_yaml = write_assets_yaml(tmp_path / "cmdb_assets.yaml", compiled)
    matcher = AssetContextMatcher.from_file(assets_yaml)

    # 1. ServiceNow match by FQDN, IP, and AWS instance alias
    ctx_snow_host = matcher.resolve(hostname="payments-api.prod.acme.test")
    assert ctx_snow_host.inventory_status == "matched"
    assert ctx_snow_host.matched_rule_id == "cmdb-snow-a1b2c3d4e5f60001"
    assert ctx_snow_host.internet_facing is True
    assert ctx_snow_host.declared_criticality == "critical"
    assert ctx_snow_host.owner == "Alice Security"

    ctx_snow_cloud = matcher.resolve(
        cloud_arn="arn:aws:ec2:us-east-1:123456789012:instance/i-0snowvm1234567890"
    )
    assert ctx_snow_cloud.inventory_status == "matched"
    assert ctx_snow_cloud.matched_rule_id == "cmdb-snow-a1b2c3d4e5f60002"
    assert ctx_snow_cloud.owner == "Database Ops"

    # 2. Qualys XML match by AWS ARN and secondary NIC public IP
    ctx_qxml_arn = matcher.resolve(
        cloud_arn="arn:aws:ec2:us-east-1:123456789012:instance/i-0qualysxml1234567"
    )
    assert ctx_qxml_arn.inventory_status == "matched"
    assert ctx_qxml_arn.matched_rule_id == "cmdb-qualys-900101"
    assert ctx_qxml_arn.internet_facing is True

    ctx_qxml_nic = matcher.resolve(ip="203.0.113.45")
    assert ctx_qxml_nic.inventory_status == "matched"
    assert ctx_qxml_nic.matched_rule_id == "cmdb-qualys-900101"

    # 3. Qualys JSON match by secondary NIC IP and GCP cloud resource path
    ctx_qjson_nic = matcher.resolve(ip="10.20.5.31")
    assert ctx_qjson_nic.inventory_status == "matched"
    assert ctx_qjson_nic.matched_rule_id == "cmdb-qualys-900202"
    assert ctx_qjson_nic.internet_facing is False

    ctx_qjson_gcp = matcher.resolve(
        cloud_arn="https://www.googleapis.com/compute/v1/projects/acme/zones/us-central1-a/instances/internal-worker"
    )
    assert ctx_qjson_gcp.inventory_status == "matched"
    assert ctx_qjson_gcp.matched_rule_id == "cmdb-qualys-900202"

    # 4. CrowdStrike match by AWS ARN, synthesized domain FQDN, and device_id
    ctx_cs_arn = matcher.resolve(
        cloud_arn="arn:aws:ec2:us-west-2:123456789012:instance/i-0csbastion1234567"
    )
    assert ctx_cs_arn.inventory_status == "matched"
    assert ctx_cs_arn.matched_rule_id == "cmdb-cs-csdev001122334455"
    assert ctx_cs_arn.internet_facing is True
    assert ctx_cs_arn.declared_criticality == "critical"
    assert ctx_cs_arn.owner == "Cloud-Sec"

    ctx_cs_fqdn = matcher.resolve(hostname="bastion-01.cloud.acme.test")
    assert ctx_cs_fqdn.matched_rule_id == "cmdb-cs-csdev001122334455"


def test_pillar3_pull_cmdb_snapshot_to_compiler_end_to_end(tmp_path: Path) -> None:
    mod = _load_pull_module()
    public_resolver = lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    # 1. ServiceNow (paginated 2 pages -> 2 records)
    snow_p1 = _http_response(
        200,
        "OK",
        json.dumps(
            {
                "result": [
                    {
                        "sys_id": "snow-e2e-1",
                        "name": "snow-e2e-1.acme.test",
                        "ip_address": "10.1.1.10",
                        "busines_criticality": "1 - most critical",
                    }
                ]
            }
        ).encode("utf-8"),
    )
    snow_p2 = _http_response(200, "OK", json.dumps({"result": []}).encode("utf-8"))
    dialer_sn, ssl_sn, reqs_sn, dialed_sn = _make_scripted_https_harness([snow_p1, snow_p2])
    snow_out = tmp_path / "pulled_snow.json"
    mod.pull_cmdb_snapshot(
        provider="servicenow",
        base_url="https://acme.service-now.com",
        output_path=snow_out,
        limit=1,
        environ={"SERVICENOW_TOKEN": "tok-value-e2e"},
        resolver=public_resolver,
        dialer=dialer_sn,
        ssl_context=ssl_sn,
    )
    assert len(reqs_sn) == 2
    assert dialed_sn == [("93.184.216.34", 443), ("93.184.216.34", 443)]
    assert ssl_sn.sni_hosts == ["acme.service-now.com", "acme.service-now.com"]
    assert stat.S_IMODE(os.lstat(snow_out).st_mode) == 0o600

    # 2. Qualys XML
    qualys_body = (
        b'<?xml version="1.0"?><ServiceResponse><data><HostAsset><id>8811</id>'
        b'<dnsHostName>q-e2e.acme.test</dnsHostName><address>10.1.2.10</address>'
        b'</HostAsset></data></ServiceResponse>'
    )
    dialer_q, ssl_q, reqs_q, _ = _make_scripted_https_harness([_http_response(200, "OK", qualys_body)])
    qualys_out = tmp_path / "pulled_qualys.xml"
    mod.pull_cmdb_snapshot(
        provider="qualys",
        base_url="https://qualysapi.qualys.com",
        output_path=qualys_out,
        output_format="xml",
        environ={"QUALYS_USERNAME": "q_user", "QUALYS_PASSWORD": "q_pass_value"},
        resolver=public_resolver,
        dialer=dialer_q,
        ssl_context=ssl_q,
    )
    assert len(reqs_q) == 1
    assert reqs_q[0]["headers"]["authorization"].startswith("Basic ")
    assert stat.S_IMODE(os.lstat(qualys_out).st_mode) == 0o600

    # 3. CrowdStrike OAuth2 -> queries/v1 -> entities/v2
    cs_oauth = _http_response(200, "OK", json.dumps({"access_token": "cs-bearer-e2e"}).encode("utf-8"))
    cs_query = _http_response(
        200,
        "OK",
        json.dumps({"resources": ["cs-e2e-dev1"], "meta": {"pagination": {"total": 1}}}).encode("utf-8"),
    )
    cs_entities = _http_response(
        200,
        "OK",
        json.dumps(
            {
                "resources": [
                    {
                        "device_id": "cs-e2e-dev1",
                        "hostname": "cs-e2e.acme.test",
                        "local_ip": "10.1.3.10",
                        "external_ip": "54.239.28.85",
                    }
                ]
            }
        ).encode("utf-8"),
    )
    dialer_cs, ssl_cs, reqs_cs, _ = _make_scripted_https_harness([cs_oauth, cs_query, cs_entities])
    cs_out = tmp_path / "pulled_cs.json"
    mod.pull_cmdb_snapshot(
        provider="crowdstrike",
        base_url="https://api.crowdstrike.com",
        output_path=cs_out,
        environ={"CROWDSTRIKE_CLIENT_ID": "cid_e2e", "CROWDSTRIKE_CLIENT_SECRET": "csec_e2e"},
        resolver=public_resolver,
        dialer=dialer_cs,
        ssl_context=ssl_cs,
    )
    assert len(reqs_cs) == 3
    assert reqs_cs[0]["request_line"].startswith("POST /oauth2/token ")
    assert reqs_cs[1]["request_line"].startswith("GET /devices/queries/devices/v1?")
    assert reqs_cs[2]["request_line"].startswith("POST /devices/entities/devices/v2 ")
    assert stat.S_IMODE(os.lstat(cs_out).st_mode) == 0o600

    # Compile all 3 pulled snapshots directly with auto-detection & verify AssetContextMatcher
    compiled = compile_inventory_sources([snow_out, qualys_out, cs_out], source="auto")
    assert set(compiled["stats"]["by_source"].keys()) == {
        "servicenow-json",
        "qualys-asset-xml",
        "crowdstrike-hosts-json",
    }
    matcher = AssetContextMatcher({"version": "v2", "rules": compiled["rules"]})
    assert matcher.resolve(hostname="snow-e2e-1.acme.test").matched_rule_id == "cmdb-snow-snow-e2e-1"
    assert matcher.resolve(hostname="q-e2e.acme.test").matched_rule_id == "cmdb-qualys-8811"
    assert matcher.resolve(hostname="cs-e2e.acme.test").internet_facing is True


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests
# ---------------------------------------------------------------------------


def test_pillar4_qualys_xml_xxe_doctype_and_entity_fail_closed(tmp_path: Path) -> None:
    secret_file = tmp_path / "canary.txt"
    secret_file.write_text("CANARY_XXE_SECRET", encoding="utf-8")

    xml_payloads = [
        # Local file XXE entity
        (
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!DOCTYPE ServiceResponse [<!ENTITY xxe SYSTEM "{secret_file.as_uri()}">]>\n'
            f'<ServiceResponse><data><HostAsset><id>1</id><name>&xxe;</name><address>10.0.0.1</address></HostAsset></data></ServiceResponse>'
        ),
        # External SYSTEM DTD on HOST_LIST_OUTPUT
        (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE HOST_LIST_OUTPUT SYSTEM "http://127.0.0.1:9/evil.dtd">\n'
            '<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST/></RESPONSE></HOST_LIST_OUTPUT>'
        ),
        # External PUBLIC DTD
        (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE ServiceResponse PUBLIC "-//Evil//DTD//EN" "http://127.0.0.1:9/evil.dtd">\n'
            '<ServiceResponse><data/></ServiceResponse>'
        ),
        # Billion laughs nested entities
        (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE ServiceResponse [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;">]>\n'
            '<ServiceResponse><data><HostAsset><id>1</id><name>&b;</name></HostAsset></data></ServiceResponse>'
        ),
        # Standalone <!ENTITY
        '<?xml version="1.0"?><!ENTITY xxe SYSTEM "file:///etc/passwd"><ServiceResponse><data/></ServiceResponse>',
        # Bare <!DOCTYPE ServiceResponse> (must fail closed on Qualys XML!)
        '<?xml version="1.0"?><!DOCTYPE ServiceResponse><ServiceResponse><data/></ServiceResponse>',
        # Bare <!DOCTYPE HOST_LIST_OUTPUT>
        '<?xml version="1.0"?><!DOCTYPE HOST_LIST_OUTPUT><HOST_LIST_OUTPUT><RESPONSE/></HOST_LIST_OUTPUT>',
    ]

    for idx, xml_text in enumerate(xml_payloads):
        p = tmp_path / f"qualys_xxe_{idx}.xml"
        p.write_text(xml_text, encoding="utf-8")
        with pytest.raises(ValueError):
            compile_inventory_sources([p], source="qualys-asset-xml")
        with pytest.raises(ValueError):
            compile_inventory_sources([p], source="auto")

    # UTF-16LE encoded DOCTYPE XXE also rejected fail-closed
    utf16_path = tmp_path / "qualys_xxe_utf16.xml"
    utf16_path.write_bytes(
        '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE ServiceResponse><ServiceResponse><data/></ServiceResponse>'.encode(
            "utf-16"
        )
    )
    with pytest.raises(ValueError):
        compile_inventory_sources([utf16_path], source="qualys-asset-xml")
    with pytest.raises(ValueError):
        compile_inventory_sources([utf16_path], source="auto")


def test_pillar4_json_nan_infinity_symlink_and_ansi_sanitization(tmp_path: Path) -> None:
    nan_cases = [
        ("servicenow-json", '{"result": [{"sys_id": "1", "name": "a.test", "score": NaN}]}'),
        ("qualys-asset-json", '{"ServiceResponse": {"data": [{"HostAsset": {"id": Infinity, "address": "10.0.0.1"}}]}}'),
        ("crowdstrike-hosts-json", '{"resources": [{"device_id": "d1", "local_ip": "10.0.0.1", "x": -Infinity}]}'),
    ]
    for idx, (fmt, body) in enumerate(nan_cases):
        p = tmp_path / f"nan_{idx}.json"
        p.write_text(body, encoding="utf-8")
        with pytest.raises(ValueError, match="Non-standard JSON"):
            compile_inventory_sources([p], source=fmt)
        with pytest.raises(ValueError, match="Non-standard JSON"):
            compile_inventory_sources([p], source="auto")

    # Symlink input rejected for all 4 new sources
    fixtures = _write_four_cmdb_fixtures(tmp_path)
    for fmt, real_path in fixtures.items():
        sym_path = tmp_path / f"sym_{fmt}{real_path.suffix}"
        sym_path.symlink_to(real_path)
        with pytest.raises(ValueError, match="symlink"):
            compile_inventory_sources([sym_path], source=fmt)
        with pytest.raises(ValueError, match="symlink"):
            compile_inventory_sources([sym_path], source="auto")

    # ANSI/OSC/control characters stripped cleanly across CMDB adapters
    dirty_snow = tmp_path / "dirty_snow.json"
    dirty_snow.write_text(
        json.dumps(
            {
                "result": [
                    {
                        "sys_id": "\x1b[31msnow-dirty-1\x1b[0m",
                        "name": "\x1b]0;pwned\x07clean-host\x00.acme.test\x1b[0m",
                        "ip_address": "10.5.5.5",
                        "owned_by": {"display_value": "\x1b[32msec-owner\x1b[0m\r\n"},
                        "location": "DC\x07-1",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    compiled = compile_inventory_sources([dirty_snow], source="auto")
    serialized = json.dumps(compiled["rules"])
    for forbidden in ("\\u001b", "\\u0007", "\\u0000", "\\r", "\\n"):
        assert forbidden not in serialized
    assert compiled["rules"][0]["id"] == "cmdb-snow-snow-dirty-1"
    assert compiled["rules"][0]["hostnames"] == ["clean-host.acme.test"]
    assert compiled["rules"][0]["owner"] == "sec-owner"


def test_pillar4_pull_cmdb_snapshot_ssrf_redirects_rebinding_and_atomic_0600(tmp_path: Path) -> None:
    mod = _load_pull_module()
    out_file = tmp_path / "blocked.json"
    sn_env = {"SERVICENOW_TOKEN": "tok-super-secret-value"}

    dial_count = 0
    dns_count = 0

    def _forbid_dial(*_a: Any, **_k: Any) -> Any:
        nonlocal dial_count
        dial_count += 1
        raise AssertionError("Socket dialer MUST NOT be called for blocked URLs!")

    def _forbid_dns(*_a: Any, **_k: Any) -> Any:
        nonlocal dns_count
        dns_count += 1
        raise AssertionError("DNS resolver MUST NOT be called for statically blocked URLs!")

    # 1. http://, embedded credentials, literal loopback/metadata/private/CGNAT/obfuscated IPs -> ZERO sockets & ZERO DNS!
    blocked_static_urls = [
        "http://acme.service-now.com",
        "https://admin:hunter2@acme.service-now.com",
        "https://127.0.0.1",
        "https://[::1]",
        "https://169.254.169.254",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:169.254.169.254]",
        "https://10.0.0.5",
        "https://172.16.0.5",
        "https://192.168.1.5",
        "https://100.64.0.5",
        "https://2130706433",  # decimal 127.0.0.1
        "https://0x7f000001",  # hex 127.0.0.1
        "https://localhost",
        "https://cmdb.local",
        "https://metadata.google.internal",
        "https://instance-data.ec2.internal",
    ]
    for bad_url in blocked_static_urls:
        with pytest.raises(ValueError):
            mod.pull_cmdb_snapshot(
                provider="servicenow",
                base_url=bad_url,
                output_path=out_file,
                environ=sn_env,
                resolver=_forbid_dns,
                dialer=_forbid_dial,
            )
    assert dial_count == 0
    assert dns_count == 0
    assert not out_file.exists()

    # Verify redacted URL never leaks credentials or query strings
    assert mod.redact_url_for_log("https://user:hunter2@acme.service-now.com/api?token=abc#frag") == (
        "https://acme.service-now.com/api"
    )

    # 2. --allow-private-cmdb allows RFC1918 while STILL blocking 169.254.169.254 IMDS & http://
    with pytest.raises(ValueError):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="https://169.254.169.254",
            output_path=out_file,
            allow_private_cmdb=True,
            environ=sn_env,
            resolver=_forbid_dns,
            dialer=_forbid_dial,
        )
    with pytest.raises(ValueError):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="http://10.20.1.5",
            output_path=out_file,
            allow_private_cmdb=True,
            environ=sn_env,
            resolver=_forbid_dns,
            dialer=_forbid_dial,
        )
    assert dial_count == 0

    # RFC1918 allowed when explicitly opted in via allow_private_cmdb=True
    dialer_priv, ssl_priv, _, dialed_priv = _make_scripted_https_harness(
        [_http_response(200, "OK", b'{"result": []}')]
    )
    priv_out = tmp_path / "onprem_snow.json"
    mod.pull_cmdb_snapshot(
        provider="servicenow",
        base_url="https://10.20.1.5",
        output_path=priv_out,
        allow_private_cmdb=True,
        environ=sn_env,
        resolver=_forbid_dns,
        dialer=dialer_priv,
        ssl_context=ssl_priv,
    )
    assert dialed_priv == [("10.20.1.5", 443)]
    assert stat.S_IMODE(os.lstat(priv_out).st_mode) == 0o600

    # 3. DNS returning private or mixed [public, metadata] IP -> ZERO sockets dialed!
    def _mixed_bad_dns(_host: str, port: int, type: int = 0) -> List[Any]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
        ]

    with pytest.raises(ValueError, match="disallowed IP"):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="https://cmdb.example.com",
            output_path=out_file,
            environ=sn_env,
            resolver=_mixed_bad_dns,
            dialer=_forbid_dial,
        )
    assert dial_count == 0

    # 4. DNS rebinding defense:
    #    (a) Single request resolves DNS ONCE and dials pinned IP directly (never calls 2nd DNS!)
    rebind_calls = 0

    def _rebinding_dns(_host: str, port: int, type: int = 0) -> List[Any]:
        nonlocal rebind_calls
        rebind_calls += 1
        ip = "93.184.216.34" if rebind_calls == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    dialer_rb, ssl_rb, _, dialed_rb = _make_scripted_https_harness(
        [_http_response(200, "OK", b'{"result": []}')]
    )
    rb_out = tmp_path / "pinned_single.json"
    mod.pull_cmdb_snapshot(
        provider="servicenow",
        base_url="https://rebind.example.com",
        output_path=rb_out,
        environ=sn_env,
        resolver=_rebinding_dns,
        dialer=dialer_rb,
        ssl_context=ssl_rb,
    )
    assert rebind_calls == 1
    assert dialed_rb == [("93.184.216.34", 443)]

    #    (b) Multi-request CrowdStrike aborts before dialing step 2 if DNS rebinds to 169.254.169.254
    rebind_calls = 0
    dialer_cs_rb, ssl_cs_rb, _, dialed_cs_rb = _make_scripted_https_harness(
        [_http_response(200, "OK", b'{"access_token": "tok-1"}')]
    )
    with pytest.raises(ValueError, match="disallowed IP"):
        mod.pull_cmdb_snapshot(
            provider="crowdstrike",
            base_url="https://rebind-cs.example.com",
            output_path=out_file,
            environ={"CROWDSTRIKE_CLIENT_ID": "id1", "CROWDSTRIKE_CLIENT_SECRET": "sec1"},
            resolver=_rebinding_dns,
            dialer=dialer_cs_rb,
            ssl_context=ssl_cs_rb,
        )
    assert rebind_calls == 2
    assert len(dialed_cs_rb) == 1  # Step 2 NEVER dialed!

    #    (c) Peer-IP spoofing / mismatch on getpeername() aborts BEFORE sending credentials
    public_resolver = lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
    dialer_spoof, ssl_spoof, reqs_spoof, _ = _make_scripted_https_harness(
        [_http_response(200, "OK", b'{"result": []}')],
        peer_ip_override="169.254.169.254",
    )
    with pytest.raises(ValueError, match="unexpected IP"):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="https://cmdb.example.com",
            output_path=out_file,
            environ=sn_env,
            resolver=public_resolver,
            dialer=dialer_spoof,
            ssl_context=ssl_spoof,
        )
    assert reqs_spoof == []

    # 5. Redirects (301/302/307/308) rejected fail-closed (never followed!)
    for code in (301, 302, 307, 308):
        dialer_rd, ssl_rd, reqs_rd, _ = _make_scripted_https_harness(
            [_http_response(code, "Redirect", b"", headers={"Location": "https://evil.example.com/steal"})]
        )
        with pytest.raises(ValueError, match="redirect"):
            mod.pull_cmdb_snapshot(
                provider="servicenow",
                base_url="https://acme.service-now.com",
                output_path=out_file,
                environ=sn_env,
                resolver=public_resolver,
                dialer=dialer_rd,
                ssl_context=ssl_rd,
            )
        assert len(reqs_rd) == 1

    # 6. Response size cap enforced (both Content-Length and streaming without Content-Length)
    dialer_cl, ssl_cl, _, _ = _make_scripted_https_harness(
        [_http_response(200, "OK", b"x" * 2048, headers={"Content-Length": "2048"})]
    )
    with pytest.raises(ValueError, match="byte cap"):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="https://acme.service-now.com",
            output_path=out_file,
            max_bytes=512,
            environ=sn_env,
            resolver=public_resolver,
            dialer=dialer_cl,
            ssl_context=ssl_cl,
        )
    dialer_stream, ssl_stream, _, _ = _make_scripted_https_harness(
        [_http_response(200, "OK", b"y" * 2048, include_content_length=False)]
    )
    with pytest.raises(ValueError, match="byte cap"):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="https://acme.service-now.com",
            output_path=out_file,
            max_bytes=512,
            environ=sn_env,
            resolver=public_resolver,
            dialer=dialer_stream,
            ssl_context=ssl_stream,
        )
    assert not out_file.exists()

    # 7. Output symlink (intact, dangling, and symdir/../escape traversal) rejected fail-closed before network I/O
    protected_target = tmp_path / "protected.json"
    protected_target.write_text('{"keep": true}', encoding="utf-8")
    sym_out = tmp_path / "sym_out.json"
    sym_out.symlink_to(protected_target)
    dangling_out = tmp_path / "dangling_out.json"
    dangling_out.symlink_to(tmp_path / "does_not_exist.json")
    real_subdir = tmp_path / "real_sub"
    real_subdir.mkdir()
    sym_subdir = tmp_path / "sym_sub"
    sym_subdir.symlink_to(real_subdir)
    traversal_out = sym_subdir / ".." / "escaped.json"

    for bad_out in (sym_out, dangling_out, traversal_out, real_subdir):
        with pytest.raises(ValueError, match="symlink|non-regular"):
            mod.pull_cmdb_snapshot(
                provider="servicenow",
                base_url="https://acme.service-now.com",
                output_path=bad_out,
                environ=sn_env,
                resolver=_forbid_dns,
                dialer=_forbid_dial,
            )
    assert protected_target.read_text(encoding="utf-8") == '{"keep": true}'
    assert not (tmp_path / "escaped.json").exists()

    # 8. Hostile Qualys XML XXE / BOM-less UTF-16LE DOCTYPE & ServiceNow NaN JSON responses rejected before disk write
    xxe_payloads = [
        b'<?xml version="1.0"?><!DOCTYPE ServiceResponse [<!ENTITY x SYSTEM "file:///etc/passwd">]><ServiceResponse/>',
        '<?xml version="1.0"?><!DOCTYPE ServiceResponse><ServiceResponse/>'.encode("utf-16-le"),
    ]
    for bad_xml in xxe_payloads:
        dialer_xxe, ssl_xxe, _, _ = _make_scripted_https_harness([_http_response(200, "OK", bad_xml)])
        with pytest.raises(ValueError, match="DOCTYPE|ENTITY"):
            mod.pull_cmdb_snapshot(
                provider="qualys",
                base_url="https://qualysapi.qualys.com",
                output_path=out_file,
                output_format="xml",
                environ={"QUALYS_USERNAME": "u", "QUALYS_PASSWORD": "p"},
                resolver=public_resolver,
                dialer=dialer_xxe,
                ssl_context=ssl_xxe,
            )
    dialer_nan, ssl_nan, _, _ = _make_scripted_https_harness([_http_response(200, "OK", b'{"result": [{"x": NaN}]}')])
    with pytest.raises(ValueError, match="Non-finite JSON"):
        mod.pull_cmdb_snapshot(
            provider="servicenow",
            base_url="https://acme.service-now.com",
            output_path=out_file,
            environ=sn_env,
            resolver=public_resolver,
            dialer=dialer_nan,
            ssl_context=ssl_nan,
        )
    assert not out_file.exists()
    assert [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_pull_cmdb_snapshot_atomic_0700_mkdir_and_darwin_root_symlink_helper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify:
    (a) `_is_trusted_darwin_root_symlink` allows macOS SSV root symlinks (`/tmp -> private/tmp`,
        `/var -> private/var`, `/etc -> private/etc`) strictly on mocked `darwin` when root-owned
        and pointing directly to `/private/<name>`, while rejecting all other symlinks fail-closed;
    (b) `atomic_write_snapshot_bytes` creates missing parent directories atomically at `0o700`
        via `os.mkdir(..., 0o700)` under `umask(0o077)` with zero transient `0o755` window.
    """
    mod = _load_pull_module()

    # (a) Darwin SSV root symlink helper & _check_no_symlinks_in_path
    root_lnk_st = os.stat_result((stat.S_IFLNK | 0o777, 1, 1, 1, 0, 0, 11, 0, 0, 0))
    user_lnk_st = os.stat_result((stat.S_IFLNK | 0o777, 2, 1, 1, 501, 20, 11, 0, 0, 0))
    root_dir_st = os.stat_result((stat.S_IFDIR | 0o755, 3, 1, 2, 0, 0, 64, 0, 0, 0))
    user_dir_st = os.stat_result((stat.S_IFDIR | 0o755, 4, 1, 2, 501, 20, 64, 0, 0, 0))

    state: Dict[str, Any] = {
        "tmp_st": root_lnk_st,
        "var_st": root_lnk_st,
        "etc_st": root_lnk_st,
        "private_tmp_st": root_dir_st,
        "private_var_st": root_dir_st,
        "private_etc_st": root_dir_st,
        "tmp_target": "private/tmp",
        "var_target": "private/var",
        "etc_target": "private/etc",
    }

    orig_lstat = os.lstat
    orig_readlink = os.readlink

    def _fake_lstat(path_obj: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        p_str = Path(path_obj).as_posix()
        if p_str == "/tmp":
            return state["tmp_st"]
        if p_str == "/var":
            return state["var_st"]
        if p_str == "/etc":
            return state["etc_st"]
        if p_str == "/private":
            return root_dir_st
        if p_str == "/private/tmp":
            return state["private_tmp_st"]
        if p_str == "/private/var":
            return state["private_var_st"]
        if p_str == "/private/etc":
            return state["private_etc_st"]
        if p_str in ("/private/tmp/work", "/private/var/folders", "/private/var/folders/work"):
            return user_dir_st
        if p_str == "/private/tmp/evil_link":
            return user_lnk_st
        if p_str in (
            "/private/tmp/work/snap.json",
            "/private/var/folders/work/snap.json",
            "/private/tmp/evil_link/snap.json",
        ):
            raise FileNotFoundError(p_str)
        return orig_lstat(path_obj, *args, **kwargs)

    def _fake_readlink(path_obj: Any, *args: Any, **kwargs: Any) -> str:
        p_str = Path(path_obj).as_posix()
        if p_str == "/tmp":
            return str(state["tmp_target"])
        if p_str == "/var":
            return str(state["var_target"])
        if p_str == "/etc":
            return str(state["etc_target"])
        if p_str == "/private/tmp/evil_link":
            return "/etc/passwd"
        return orig_readlink(path_obj, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "readlink", _fake_readlink)

    # Non-Darwin (Linux) MUST reject `/tmp` and `/var` symlinks even if root-owned
    monkeypatch.setattr(mod.sys, "platform", "linux")
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) is None
    assert mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) is None
    with pytest.raises(ValueError, match="Refusing symlink"):
        mod._check_no_symlinks_in_path(Path("/tmp/work/snap.json"))

    # Mocked Darwin: root-owned `/tmp -> private/tmp`, `/var -> private/var`, `/etc -> private/etc` allowed
    monkeypatch.setattr(mod.sys, "platform", "darwin")
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) == Path("/private/tmp")
    assert mod._is_trusted_darwin_root_symlink(Path("/var"), root_lnk_st) == Path("/private/var")
    assert mod._is_trusted_darwin_root_symlink(Path("/etc"), root_lnk_st) == Path("/private/etc")
    mod._check_no_symlinks_in_path(Path("/tmp/work/snap.json"))
    mod._check_no_symlinks_in_path(Path("/var/folders/work/snap.json"))

    # Non-root-level symlinks, non-root uid, hijacked target, symlink/non-root `/private/*`, and nested evil symlinks fail closed
    assert mod._is_trusted_darwin_root_symlink(Path("/var/tmp"), root_lnk_st) is None
    assert mod._is_trusted_darwin_root_symlink(Path("/home/tmp"), root_lnk_st) is None
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), user_lnk_st) is None
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_dir_st) is None

    state["tmp_target"] = "/Users/attacker/tmp"
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) is None
    with pytest.raises(ValueError, match="Refusing symlink"):
        mod._check_no_symlinks_in_path(Path("/tmp/work/snap.json"))
    state["tmp_target"] = "private/tmp"

    state["private_tmp_st"] = root_lnk_st
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) is None
    state["private_tmp_st"] = user_dir_st
    assert mod._is_trusted_darwin_root_symlink(Path("/tmp"), root_lnk_st) is None
    state["private_tmp_st"] = root_dir_st

    with pytest.raises(ValueError, match="Refusing symlink"):
        mod._check_no_symlinks_in_path(Path("/tmp/evil_link/snap.json"))

    # Restore real lstat/readlink before testing real filesystem atomic 0o700 directory creation
    monkeypatch.setattr(os, "lstat", orig_lstat)
    monkeypatch.setattr(os, "readlink", orig_readlink)
    monkeypatch.setattr(mod.sys, "platform", sys.platform)

    # (b) Atomic 0o700 directory creation under permissive umask (0o022) — zero 0o755 window
    if os.name == "posix":
        orig_mkdir = os.mkdir
        orig_chmod = os.chmod
        orig_umask = os.umask
        mkdir_observations: List[Tuple[str, int, int, int]] = []
        chmod_calls: List[Tuple[str, int]] = []

        def _spy_mkdir(path_arg: Any, mode: int = 0o777, *args: Any, **kwargs: Any) -> None:
            active_mask = orig_umask(0o077)
            orig_umask(active_mask)
            orig_mkdir(path_arg, mode, *args, **kwargs)
            born_mode = stat.S_IMODE(orig_lstat(str(path_arg)).st_mode)
            mkdir_observations.append((str(path_arg), mode, active_mask, born_mode))

        def _spy_chmod(path_arg: Any, mode: int, *args: Any, **kwargs: Any) -> None:
            chmod_calls.append((str(path_arg), mode))
            orig_chmod(path_arg, mode, *args, **kwargs)

        prev_umask = orig_umask(0o022)
        try:
            monkeypatch.setattr(os, "mkdir", _spy_mkdir)
            monkeypatch.setattr(os, "chmod", _spy_chmod)

            parent_a = tmp_path / "atomic_parent_a"
            parent_b = parent_a / "atomic_parent_b"
            snap_target = parent_b / "cmdb_snapshot.json"

            written = mod.atomic_write_snapshot_bytes(snap_target, b'{"result": []}\n')
            assert written == snap_target

            assert len(mkdir_observations) == 2
            assert mkdir_observations[0] == (str(parent_a), 0o700, 0o077, 0o700)
            assert mkdir_observations[1] == (str(parent_b), 0o700, 0o077, 0o700)
            assert chmod_calls == []

            # Confirm umask was cleanly restored to 0o022
            restored_mask = orig_umask(0o022)
            orig_umask(restored_mask)
            assert restored_mask == 0o022

            assert stat.S_IMODE(orig_lstat(str(parent_a)).st_mode) == 0o700
            assert stat.S_IMODE(orig_lstat(str(parent_b)).st_mode) == 0o700
            assert stat.S_IMODE(orig_lstat(str(snap_target)).st_mode) == 0o600
        finally:
            orig_umask(prev_umask)
