# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit test suite for VulnParse-Pin v2.1.0 inventory_compiler."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from ruamel.yaml import YAML

import vulnparse_pin.core.assets_context as assets_context_mod
from vulnparse_pin.core.assets_context import AssetContextMatcher, locked_yaml_file
from vulnparse_pin.core.inventory_compiler import (
    SUPPORTED_INVENTORY_SOURCES,
    audit_assets_against_db,
    bootstrap_shadow_stubs,
    compile_inventory_sources,
    merge_compiled_rules,
    promote_shadow_asset_rule,
    render_assets_audit_markdown,
    write_assets_yaml,
)
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.storage.db import VppDatabase
from vulnparse_pin.storage.repositories import ensure_run


def _null_logger() -> Any:
    return SimpleNamespace(
        debug=lambda *a, **k: None,
        info=lambda *a, **k: None,
        warning=lambda *a, **k: None,
        error=lambda *a, **k: None,
        exception=lambda *a, **k: None,
    )


def _write_seven_source_fixtures(tmp_path: Path) -> Dict[str, Path]:
    # 1. netbox-json
    nb_json = tmp_path / "netbox_devices.json"
    nb_json.write_text(
        json.dumps(
            {
                "count": 2,
                "results": [
                    {
                        "id": 101,
                        "name": "nb-edge-01.acme.test",
                        "status": {"value": "active", "label": "Active"},
                        "device_role": {"name": "Edge Gateway", "slug": "edge-gateway"},
                        "site": {"name": "US-East", "slug": "us-east"},
                        "tenant": {"name": "Platform", "slug": "platform"},
                        "primary_ip4": {"address": "10.20.1.50/24", "dns_name": "edge01.acme.test"},
                        "tags": [{"name": "DMZ", "slug": "dmz"}],
                        "custom_fields": {"criticality": "critical", "owner": "netops@acme.test", "env": "prod"},
                    },
                    {
                        "id": 102,
                        "name": "nb-internal-db.acme.test",
                        "status": {"value": "active", "label": "Active"},
                        "device_role": {"name": "Database", "slug": "database"},
                        "primary_ip4": {"address": "10.20.2.15/24"},
                        "tags": [{"name": "Internal", "slug": "internal"}],
                        "custom_fields": {"criticality": "high"},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    # 2. netbox-csv
    nb_csv = tmp_path / "netbox_export.csv"
    nb_csv.write_text(
        "name,status,site,device_role,primary_ip4,tenant,tags\n"
        "nb-csv-app.acme.test,Active,dc1,app-server,10.30.1.25/24,app-team,\"prod,private\"\n",
        encoding="utf-8",
    )

    # 3. aws-ec2
    aws_json = tmp_path / "aws_ec2.json"
    aws_json.write_text(
        json.dumps(
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-0abc123456789def0",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.40.1.10",
                                "PublicIpAddress": "54.239.28.85",
                                "PublicDnsName": "ec2-54-239-28-85.compute-1.amazonaws.com",
                                "VpcId": "vpc-112233",
                                "InstanceType": "m6i.large",
                                "Placement": {"AvailabilityZone": "us-east-1a"},
                                "Tags": [
                                    {"Key": "Name", "Value": "checkout-api.prod.acme.test"},
                                    {"Key": "Owner", "Value": "payments-team"},
                                    {"Key": "Env", "Value": "prod"},
                                    {"Key": "Criticality", "Value": "tier0"},
                                ],
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    # 4. gcp-compute
    gcp_json = tmp_path / "gcp_instances.json"
    gcp_json.write_text(
        json.dumps(
            [
                {
                    "id": "8123456789012345678",
                    "name": "gcp-ingress-01",
                    "status": "RUNNING",
                    "zone": "https://www.googleapis.com/compute/v1/projects/acme/zones/us-central1-a",
                    "machineType": "https://www.googleapis.com/compute/v1/projects/acme/machineTypes/e2-standard-4",
                    "networkInterfaces": [
                        {
                            "networkIP": "10.128.0.12",
                            "accessConfigs": [{"natIP": "34.120.5.10"}],
                        }
                    ],
                    "labels": {"owner": "cloud-sre", "env": "prod", "criticality": "high"},
                    "tags": {"items": ["https-server", "edge"]},
                }
            ]
        ),
        encoding="utf-8",
    )

    # 5. azure-vm
    azure_json = tmp_path / "azure_vms.json"
    azure_json.write_text(
        json.dumps(
            [
                {
                    "name": "az-portal-01",
                    "vmId": "f8a1b2c3-4567-89ab-cdef-0123456789ab",
                    "resourceGroup": "rg-prod-web",
                    "location": "eastus",
                    "powerState": "VM running",
                    "privateIps": "10.50.0.4",
                    "publicIps": "20.42.1.5",
                    "fqdns": "portal.acme.test",
                    "tags": {"owner": "web-eng", "env": "prod", "criticality": "high"},
                }
            ]
        ),
        encoding="utf-8",
    )

    # 6. generic csv
    generic_csv = tmp_path / "generic_assets.csv"
    generic_csv.write_text(
        "id,hostname,ip,uri,image,internet_facing,criticality,owner,env,tags\n"
        "csv-api-01,api.acme.test,10.60.0.10,https://api.acme.test/v1,ghcr.io/acme/api:1.2,false,medium,api-team,staging,\"service=api;tier=app\"\n",
        encoding="utf-8",
    )

    # 7. nmap-xml
    nmap_xml = tmp_path / "nmap_scan.xml"
    nmap_xml.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.95">
  <host>
    <status state="up"/>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames><hostname name="nmap-pub.acme.test" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="10.70.1.5" addrtype="ipv4"/>
    <hostnames><hostname name="nmap-priv.acme.test" type="PTR"/></hostnames>
  </host>
  <host>
    <status state="up"/>
    <address addr="100.64.1.5" addrtype="ipv4"/>
    <hostnames><hostname name="nmap-cgnat.acme.test" type="PTR"/></hostnames>
  </host>
</nmaprun>
""",
        encoding="utf-8",
    )

    return {
        "netbox-json": nb_json,
        "netbox-csv": nb_csv,
        "aws-ec2": aws_json,
        "gcp-compute": gcp_json,
        "azure-vm": azure_json,
        "csv": generic_csv,
        "nmap-xml": nmap_xml,
    }


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics
# ---------------------------------------------------------------------------


def test_pillar1_all_seven_sources_and_auto_detection(tmp_path: Path) -> None:
    assert SUPPORTED_INVENTORY_SOURCES == (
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

    fixtures = _write_seven_source_fixtures(tmp_path)

    # Explicit source mode for every one of the 7 formats
    for fmt, fpath in fixtures.items():
        res = compile_inventory_sources([fpath], source=fmt)
        assert res["version"] == "v2"
        assert res["stats"]["sources_processed"] == 1
        assert res["stats"]["by_source"][fmt] == len(res["rules"])
        assert len(res["rules"]) >= 1
        for rule in res["rules"]:
            assert rule["tags"]["vpp_source"] == fmt

    # Combined auto-detection across all 7 files
    combined = compile_inventory_sources(list(fixtures.values()), source="auto")
    assert combined["stats"]["sources_processed"] == 7
    assert set(combined["stats"]["by_source"].keys()) == set(fixtures.keys())
    assert combined["stats"]["rules_compiled"] == len(combined["rules"]) == 10

    rules_by_id = {r["id"]: r for r in combined["rules"]}

    # NetBox interface CIDR '10.20.1.50/24' MUST become host '/32', never '/24'
    nb_edge = rules_by_id["netbox-nb-edge-01.acme.test"]
    assert nb_edge["cidrs"] == ["10.20.1.50/32"]
    assert nb_edge["internet_facing"] is True
    assert nb_edge["criticality"] == "critical"
    assert nb_edge["owner"] == "netops@acme.test"

    nb_db = rules_by_id["netbox-nb-internal-db.acme.test"]
    assert nb_db["cidrs"] == ["10.20.2.15/32"]
    assert nb_db["internet_facing"] is False

    # NetBox CSV
    nb_csv_rule = rules_by_id["netbox-nb-csv-app.acme.test"]
    assert nb_csv_rule["cidrs"] == ["10.30.1.25/32"]
    assert nb_csv_rule["internet_facing"] is False
    assert nb_csv_rule["owner"] == "app-team"

    # AWS EC2
    aws_rule = rules_by_id["aws-i-0abc123456789def0"]
    assert "10.40.1.10/32" in aws_rule["cidrs"]
    assert "54.239.28.85/32" in aws_rule["cidrs"]
    assert aws_rule["internet_facing"] is True
    assert aws_rule["criticality"] == "critical"
    assert aws_rule["owner"] == "payments-team"

    # GCP Compute
    gcp_rule = rules_by_id["gcp-gcp-ingress-01"]
    assert "10.128.0.12/32" in gcp_rule["cidrs"]
    assert "34.120.5.10/32" in gcp_rule["cidrs"]
    assert gcp_rule["internet_facing"] is True
    assert gcp_rule["tags"]["gcp_zone"] == "us-central1-a"

    # Azure VM
    az_rule = rules_by_id["azure-az-portal-01"]
    assert "10.50.0.4/32" in az_rule["cidrs"]
    assert "20.42.1.5/32" in az_rule["cidrs"]
    assert "portal.acme.test" in az_rule["hostnames"]
    assert az_rule["internet_facing"] is True

    # Generic CSV
    csv_rule = rules_by_id["csv-api-01"]
    assert csv_rule["uris"] == ["https://api.acme.test/v1"]
    assert csv_rule["images"] == ["ghcr.io/acme/api:1.2"]
    assert csv_rule["internet_facing"] is False

    # Nmap XML exposure semantics: public -> True, RFC1918 -> False, CGNAT -> None
    assert rules_by_id["nmap-nmap-pub.acme.test"]["internet_facing"] is True
    assert rules_by_id["nmap-nmap-priv.acme.test"]["internet_facing"] is False
    assert rules_by_id["nmap-nmap-cgnat.acme.test"]["internet_facing"] is None


def test_pillar1_csv_column_map_and_clean_errors(tmp_path: Path) -> None:
    custom_csv = tmp_path / "custom.csv"
    custom_csv.write_text(
        "SrvFqdn,AddrV4,Squad,RiskTier,PublicFlag,Labels\n"
        "billing-01.corp.local,10.88.1.9,finops,p0,true,\"pci=true;dmz\"\n",
        encoding="utf-8",
    )

    # Canonical -> CSV header mapping
    res_a = compile_inventory_sources(
        [custom_csv],
        source="csv",
        column_map={
            "hostname": "SrvFqdn",
            "ip": "AddrV4",
            "owner": "Squad",
            "criticality": "RiskTier",
            "internet_facing": "PublicFlag",
            "tags": "Labels",
        },
    )
    assert len(res_a["rules"]) == 1
    r = res_a["rules"][0]
    assert r["hostnames"] == ["billing-01.corp.local"]
    assert r["cidrs"] == ["10.88.1.9/32"]
    assert r["owner"] == "finops"
    assert r["criticality"] == "critical"
    assert r["internet_facing"] is True
    assert r["tags"]["pci"] == "true"

    # Reverse orientation (CSV header -> canonical) also works cleanly
    res_b = compile_inventory_sources(
        [custom_csv],
        source="csv",
        column_map={"SrvFqdn": "hostname", "AddrV4": "ip", "Squad": "owner"},
    )
    assert res_b["rules"][0]["hostnames"] == ["billing-01.corp.local"]
    assert res_b["rules"][0]["owner"] == "finops"

    # Clean errors on unknown source, empty inputs, malformed JSON/XML/CSV
    with pytest.raises(ValueError, match="Unsupported inventory source"):
        compile_inventory_sources([custom_csv], source="terraform-hcl")

    with pytest.raises(ValueError, match="At least one inventory input"):
        compile_inventory_sources([])

    bad_single_path: Any = str(custom_csv)
    with pytest.raises(ValueError, match="sequence of paths"):
        compile_inventory_sources(bad_single_path)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed JSON"):
        compile_inventory_sources([bad_json], source="auto")

    nan_json = tmp_path / "nan.json"
    nan_json.write_text('{"Reservations": [], "bad": NaN}', encoding="utf-8")
    with pytest.raises(ValueError, match="Non-standard JSON"):
        compile_inventory_sources([nan_json], source="aws-ec2")

    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<nmaprun><host><unclosed>", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed Nmap XML"):
        compile_inventory_sources([bad_xml], source="nmap-xml")

    other_xml = tmp_path / "other.xml"
    other_xml.write_text("<inventory><node/></inventory>", encoding="utf-8")
    with pytest.raises(ValueError, match="Unsupported XML inventory root"):
        compile_inventory_sources([other_xml], source="auto")

    unmapped_csv = tmp_path / "unmapped.csv"
    unmapped_csv.write_text("col_a,col_b\nfoo,bar\n", encoding="utf-8")
    with pytest.raises(ValueError, match="No valid asset selectors"):
        compile_inventory_sources([unmapped_csv], source="csv")

    with pytest.raises(FileNotFoundError):
        compile_inventory_sources([tmp_path / "does_not_exist.json"])


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases
# ---------------------------------------------------------------------------


def test_pillar2_250_host_synthetic_fleet_compilation_and_matcher(tmp_path: Path) -> None:
    # Build 250 synthetic hosts across 5 sources: 80 NetBox + 70 AWS + 40 GCP + 30 Azure + 30 Nmap
    expected_hosts: List[Dict[str, Any]] = []

    nb_records = []
    for i in range(80):
        ip = f"10.10.{i // 250}.{(i % 250) + 1}"
        host = f"nb-host-{i:03d}.fleet.internal"
        is_dmz = (i % 5 == 0)
        nb_records.append(
            {
                "id": 1000 + i,
                "name": host,
                "status": {"value": "active"},
                "device_role": {"slug": "server"},
                "primary_ip4": {"address": f"{ip}/24"},
                "tags": [{"slug": "dmz"}] if is_dmz else [{"slug": "internal"}],
                "custom_fields": {"criticality": "high" if is_dmz else "medium", "owner": f"team-{i % 4}"},
            }
        )
        expected_hosts.append({"ip": ip, "hostname": host, "facing": True if is_dmz else False})
    nb_path = tmp_path / "fleet_netbox.json"
    nb_path.write_text(json.dumps({"count": 80, "results": nb_records}), encoding="utf-8")

    aws_instances = []
    for i in range(70):
        priv_ip = f"10.20.0.{i + 1}"
        pub_ip = f"52.10.0.{i + 1}" if i % 2 == 0 else None
        host = f"aws-host-{i:03d}.fleet.cloud"
        inst: Dict[str, Any] = {
            "InstanceId": f"i-fleet{i:010d}",
            "State": {"Name": "running"},
            "PrivateIpAddress": priv_ip,
            "Tags": [{"Key": "Name", "Value": host}, {"Key": "Owner", "Value": "aws-ops"}],
        }
        if pub_ip:
            inst["PublicIpAddress"] = pub_ip
        aws_instances.append(inst)
        expected_hosts.append({"ip": priv_ip, "hostname": host, "facing": True if pub_ip else None})
    aws_path = tmp_path / "fleet_aws.json"
    aws_path.write_text(json.dumps({"Reservations": [{"Instances": aws_instances}]}), encoding="utf-8")

    gcp_instances = []
    for i in range(40):
        priv_ip = f"10.30.0.{i + 1}"
        host = f"gcp-node-{i:03d}"
        ni: Dict[str, Any] = {"networkIP": priv_ip}
        facing: Any = None
        if i % 4 == 0:
            ni["accessConfigs"] = [{"natIP": f"34.100.0.{i + 1}"}]
            facing = True
        gcp_instances.append(
            {
                "id": str(900000 + i),
                "name": host,
                "status": "RUNNING",
                "zone": "zones/us-central1-a",
                "networkInterfaces": [ni],
                "labels": {"env": "prod"},
            }
        )
        expected_hosts.append({"ip": priv_ip, "hostname": host, "facing": facing})
    gcp_path = tmp_path / "fleet_gcp.json"
    gcp_path.write_text(json.dumps(gcp_instances), encoding="utf-8")

    azure_vms = []
    for i in range(30):
        priv_ip = f"10.40.0.{i + 1}"
        host = f"az-vm-{i:03d}.fleet.azure"
        pub_ip = f"20.80.0.{i + 1}" if i % 3 == 0 else ""
        azure_vms.append(
            {
                "name": f"az-vm-{i:03d}",
                "vmId": f"00000000-0000-0000-0000-{i:012d}",
                "powerState": "VM running",
                "privateIps": priv_ip,
                "publicIps": pub_ip,
                "fqdns": host,
                "tags": {"owner": "azure-ops"},
            }
        )
        expected_hosts.append({"ip": priv_ip, "hostname": host, "facing": True if pub_ip else None})
    azure_path = tmp_path / "fleet_azure.json"
    azure_path.write_text(json.dumps(azure_vms), encoding="utf-8")

    nmap_hosts_xml = []
    for i in range(30):
        is_pub = (i % 3 == 0)
        ip = f"203.0.113.{i + 10}" if is_pub else f"10.50.0.{i + 1}"
        host = f"nmap-host-{i:03d}.fleet.net"
        nmap_hosts_xml.append(
            f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            f'<hostnames><hostname name="{host}" type="PTR"/></hostnames></host>'
        )
        expected_hosts.append({"ip": ip, "hostname": host, "facing": True if is_pub else False})
    nmap_path = tmp_path / "fleet_nmap.xml"
    nmap_path.write_text(
        '<?xml version="1.0"?><nmaprun scanner="nmap">' + "".join(nmap_hosts_xml) + "</nmaprun>",
        encoding="utf-8",
    )

    compiled = compile_inventory_sources([nb_path, aws_path, gcp_path, azure_path, nmap_path], source="auto")
    assert compiled["stats"]["sources_processed"] == 5
    assert compiled["stats"]["rules_compiled"] == 250
    assert len(compiled["rules"]) == 250
    assert len({r["id"].lower() for r in compiled["rules"]}) == 250

    out_yaml = write_assets_yaml(tmp_path / "fleet_assets.yaml", compiled)
    matcher = AssetContextMatcher.from_file(out_yaml)
    assert len(matcher.rules) == 250

    for item in expected_hosts:
        ctx = matcher.resolve(ip=item["ip"], hostname=item["hostname"])
        assert ctx.inventory_status == "matched"
        assert ctx.internet_facing is item["facing"]


def test_pillar2_idempotent_merge_preserves_hand_authored_decisions_and_pins() -> None:
    existing_doc: Dict[str, Any] = {
        "version": "v2",
        "defaults": {
            "criticality": "medium",
            "internet_facing": False,
            "owner": "default-sec",
        },
        "rules": [
            {
                "id": "internal-corp-net",
                "cidrs": ["10.20.0.0/16"],
                "internet_facing": False,
                "criticality": "low",
                "owner": "corp-net",
            },
            {
                "id": "edge-api",
                "aliases": ["203.0.113.10", "edge-api.acme.test"],
                "internet_facing": True,
                "criticality": "critical",
                "owner": "platform-sec@acme.test",
                "env": ["prod", "dmz"],
                "tags": {"tier": "tier0"},
            },
            {
                "id": "aws-i-001",
                "aliases": ["i-001", "custom-alias-001"],
                "cidrs": ["10.0.1.10/32"],
                "hostnames": ["old-app.internal"],
                "internet_facing": False,
                "criticality": "critical",
                "owner": "payments-owner",
                "env": ["prod", "pci"],
                "tags": {"vpp_source": "aws-ec2", "compliance": "pci-dss"},
            },
        ],
        "decisions": [
            {
                "id": "dec-edge-waf",
                "asset_id": "edge-api",
                "cve_or_rule_id": "CVE-2024-1234",
                "status": "deferred",
                "rationale": "Compensating WAF rule active.",
                "expires_at": "2027-06-30",
            }
        ],
    }

    compiled_rules = [
        {
            "id": "netbox-edge-api.acme.test",
            "cidrs": ["203.0.113.10/32", "10.20.1.10/32"],
            "hostnames": ["edge-api.acme.test"],
            "internet_facing": None,
            "criticality": "low",
            "owner": "cmdb-sync",
            "env": ["staging"],
            "tags": {"vpp_source": "netbox-json", "netbox_site": "us-east"},
        },
        {
            "id": "aws-i-001",
            "aliases": ["i-001"],
            "cidrs": ["10.0.1.99/32"],
            "hostnames": ["new-app.internal"],
            "internet_facing": None,
            "criticality": "low",
            "owner": "auto-sync",
            "env": ["dev"],
            "tags": {"vpp_source": "aws-ec2", "aws_vpc_id": "vpc-99"},
        },
        {
            "id": "aws-i-002",
            "aliases": ["i-002"],
            "cidrs": ["10.20.1.50/32"],
            "hostnames": ["worker-02.internal"],
            "internet_facing": None,
            "tags": {"vpp_source": "aws-ec2"},
        },
    ]

    merged1, stats1 = merge_compiled_rules(existing_doc, compiled_rules, overwrite_pinned=False)
    assert merged1["version"] == "v2"
    assert merged1["defaults"] == existing_doc["defaults"]
    assert merged1["decisions"] == existing_doc["decisions"]
    assert stats1["added"] == 1
    assert stats1["updated"] == 2
    assert stats1["preserved_hand_authored"] == 2
    assert stats1["preserved_pinned_fields"] >= 8

    by_id = {r["id"]: r for r in merged1["rules"]}
    assert set(by_id.keys()) == {"internal-corp-net", "edge-api", "aws-i-001", "aws-i-002"}

    # Hand-authored subnet rule was NOT clobbered by 10.20.1.50/32
    assert by_id["internal-corp-net"]["cidrs"] == ["10.20.0.0/16"]

    # Hand-authored host rule refreshed IPs while keeping pinned criticality/exposure/owner/env/custom tag
    edge = by_id["edge-api"]
    assert "10.20.1.10/32" in edge["cidrs"]
    assert edge["criticality"] == "critical"
    assert edge["internet_facing"] is True
    assert edge["owner"] == "platform-sec@acme.test"
    assert edge["env"] == ["prod", "dmz"]
    assert edge["tags"]["tier"] == "tier0"
    assert edge["tags"]["netbox_site"] == "us-east"
    assert "vpp_source" not in edge["tags"]

    # Previously compiled AWS rule refreshed rotated IP & hostname while preserving human pins
    aws1 = by_id["aws-i-001"]
    assert aws1["cidrs"] == ["10.0.1.99/32"]
    assert aws1["hostnames"] == ["new-app.internal"]
    assert "custom-alias-001" in aws1["aliases"]
    assert aws1["criticality"] == "critical"
    assert aws1["internet_facing"] is False
    assert aws1["owner"] == "payments-owner"
    assert aws1["env"] == ["prod", "pci"]
    assert aws1["tags"]["compliance"] == "pci-dss"
    assert aws1["tags"]["aws_vpc_id"] == "vpc-99"
    assert aws1["tags"]["vpp_source"] == "aws-ec2"

    # Idempotency: merging the exact same compiled_rules again produces an identical document
    merged2, stats2 = merge_compiled_rules(merged1, compiled_rules, overwrite_pinned=False)
    assert merged2 == merged1
    assert stats2["added"] == 0
    assert stats2["preserved_hand_authored"] == 2

    # overwrite_pinned=True replaces pinned fields with incoming values
    merged_ow, _ = merge_compiled_rules(existing_doc, compiled_rules, overwrite_pinned=True)
    ow_by_id = {r["id"]: r for r in merged_ow["rules"]}
    assert ow_by_id["aws-i-001"]["criticality"] == "low"
    assert ow_by_id["aws-i-001"]["owner"] == "auto-sync"
    assert ow_by_id["aws-i-001"]["internet_facing"] is None


def test_pillar2_exposure_honesty_and_inactive_skipping(tmp_path: Path) -> None:
    aws_file = tmp_path / "aws_mixed.json"
    aws_file.write_text(
        json.dumps(
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-priv-ambiguous",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.0.1.5",
                                "Tags": [{"Key": "Env", "Value": "prod"}],
                            },
                            {
                                "InstanceId": "i-priv-dmz",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.0.1.6",
                                "Tags": [{"Key": "Zone", "Value": "dmz"}],
                            },
                            {
                                "InstanceId": "i-priv-internal",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.0.1.7",
                                "Tags": [{"Key": "internet_facing", "Value": "false"}],
                            },
                            {
                                "InstanceId": "i-terminated-box",
                                "State": {"Name": "terminated"},
                                "PrivateIpAddress": "10.0.1.8",
                            },
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    nb_file = tmp_path / "nb_inactive.json"
    nb_file.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "id": 1,
                        "name": "decomm-srv.corp",
                        "status": {"value": "offline"},
                        "primary_ip4": {"address": "10.0.2.5/24"},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    nmap_file = tmp_path / "nmap_down.xml"
    nmap_file.write_text(
        '<?xml version="1.0"?><nmaprun><host><status state="down"/>'
        '<address addr="10.0.3.5" addrtype="ipv4"/></host></nmaprun>',
        encoding="utf-8",
    )

    # Default: default_private_exposure=None MUST NOT guess False; inactive records skipped
    res_honest = compile_inventory_sources([aws_file, nb_file, nmap_file], source="auto")
    assert res_honest["stats"]["skipped_inactive"] == 3
    by_id = {r["id"]: r for r in res_honest["rules"]}
    assert by_id["aws-i-priv-ambiguous"]["internet_facing"] is None
    assert by_id["aws-i-priv-dmz"]["internet_facing"] is True
    assert by_id["aws-i-priv-internal"]["internet_facing"] is False
    assert "aws-i-terminated-box" not in by_id

    # Explicit default_private_exposure=False sets private-only ambiguous records to False
    res_opt_in = compile_inventory_sources(
        [aws_file], source="aws-ec2", default_private_exposure=False
    )
    by_id_opt = {r["id"]: r for r in res_opt_in["rules"]}
    assert by_id_opt["aws-i-priv-ambiguous"]["internet_facing"] is False
    assert by_id_opt["aws-i-priv-dmz"]["internet_facing"] is True

    # include_inactive=True includes terminated/offline/down records
    res_all = compile_inventory_sources([aws_file, nb_file, nmap_file], source="auto", include_inactive=True)
    assert res_all["stats"]["skipped_inactive"] == 0
    assert len(res_all["rules"]) == 6


def test_pillar2_db_audit_stale_rules_markdown_and_bootstrap_stubs(tmp_path: Path) -> None:
    db_path = tmp_path / "audit_ws.vpp.db"
    run_id = "run-audit-210"

    with VppDatabase(db_path) as db:
        ensure_run(db, run_id)
        db.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
                image_or_repo, os, declared_criticality, derived_criticality,
                internet_facing, owner, env_tags_json, inventory_status,
                matched_rule_id, open_ports_json
            ) VALUES
                (?, 'aid_v2_edge', 'host=edge.acme.test|ip=203.0.113.10', 'edge.acme.test', '203.0.113.10', NULL, NULL, 'Linux', 'critical', 'critical', TRUE, 'secops', '["prod"]', 'matched', 'rule-edge', '[80, 443]'),
                (?, 'aid_v2_db', 'host=db-01.corp.local|ip=10.20.1.50', 'db-01.corp.local', '10.20.1.50', NULL, NULL, 'Linux', 'medium', 'medium', NULL, NULL, '[]', 'unmatched_shadow', NULL, '[5432]'),
                (?, 'aid_v2_app', 'host=app-01.corp.local|ip=10.20.1.60', 'app-01.corp.local', '10.20.1.60', NULL, NULL, 'Linux', 'high', 'high', FALSE, 'app-team', '["prod"]', 'matched', 'rule-corp', '[8080]'),
                (?, 'aid_v2_shadow', 'host=rogue|ip=198.51.100.77', 'rogue|<b>\x1b[31mhost\x1b[0m', '198.51.100.77', NULL, NULL, 'Windows', 'medium', 'high', TRUE, NULL, '[]', 'unmatched_shadow', NULL, '[3389, 443]')
            """,
            [run_id, run_id, run_id, run_id],
        )
        db.execute(
            """
            INSERT INTO findings (
                run_id, finding_id, asset_id, scoring_track, primary_cve,
                cves_json, cwes_json, ghsa_ids_json, title, source_format
            ) VALUES
                (?, 'fid_1', 'aid_v2_edge', 'cve_threat', 'CVE-2024-0001', '["CVE-2024-0001"]', '[]', '[]', 'Edge KEV', 'nessus'),
                (?, 'fid_2', 'aid_v2_shadow', 'cve_threat', 'CVE-2024-0001', '["CVE-2024-0001"]', '[]', '[]', 'Shadow KEV', 'nuclei'),
                (?, 'fid_3', 'aid_v2_shadow', 'exposure_weakness', NULL, '[]', '[]', '[]', 'Open RDP', 'nmap')
            """,
            [run_id, run_id, run_id],
        )
        db.execute(
            """
            INSERT INTO enrichment_snapshots (run_id, cve_id, in_kev)
            VALUES (?, 'CVE-2024-0001', TRUE)
            """,
            [run_id],
        )
        db.execute(
            """
            INSERT INTO scores (run_id, finding_id, asset_id, scoring_track, raw_risk_score, operational_score, risk_band)
            VALUES
                (?, 'fid_1', 'aid_v2_edge', 'cve_threat', 9.5, 9.5, 'critical'),
                (?, 'fid_2', 'aid_v2_shadow', 'cve_threat', 9.8, 9.8, 'critical')
            """,
            [run_id, run_id],
        )

    matcher = AssetContextMatcher(
        {
            "version": "v2",
            "rules": [
                {"id": "rule-edge", "cidrs": ["203.0.113.10/32"], "internet_facing": True, "criticality": "critical"},
                {"id": "rule-corp", "cidrs": ["10.20.1.0/24"], "internet_facing": None, "owner": "infra"},
                {"id": "stale-legacy-vpn", "cidrs": ["172.31.99.99/32"], "owner": "old-netops"},
            ],
        }
    )

    # Read-only DB audit succeeds and detects live matches, coverage %, unknown exposure, and stale rules
    with VppDatabase(db_path, read_only=True) as ro_db:
        audit = audit_assets_against_db(ro_db, run_id, asset_matcher=matcher)
        assert audit["run_id"] == run_id
        assert audit["total_assets"] == 4
        assert audit["matched_assets"] == 3  # edge + db + app matched by live matcher
        assert audit["shadow_assets_count"] == 1
        assert audit["coverage_pct"] == 75.0
        assert audit["unknown_exposure_count"] == 1  # aid_v2_db has internet_facing=None
        assert audit["stale_rule_ids"] == ["stale-legacy-vpn"]
        assert len(audit["stale_rules"]) == 1
        assert audit["shadow_assets"][0]["asset_id"] == "aid_v2_shadow"
        assert audit["shadow_assets"][0]["finding_count"] == 2
        assert audit["shadow_assets"][0]["kev_count"] == 1

        md = render_assets_audit_markdown(audit)
        assert "# Asset Inventory Audit" in md
        assert "75.00%" in md
        assert "stale-legacy-vpn" in md
        # Adversarial characters in hostname MUST be escaped and ANSI stripped
        assert "\x1b[" not in md
        assert "<b>" not in md
        assert "&lt;b&gt;" in md
        assert "\\|" in md

        # Unknown run_id fails closed
        with pytest.raises(ValueError, match="does not exist"):
            audit_assets_against_db(ro_db, "missing-run-id")

        # bootstrap_shadow_stubs default vs include_matched=True
        stubs_shadow = bootstrap_shadow_stubs(ro_db, run_id)
        assert stubs_shadow["version"] == "v2"
        assert len(stubs_shadow["rules"]) == 2  # db and shadow are unmatched_shadow in DB
        for r in stubs_shadow["rules"]:
            assert r["tags"]["vpp_source"] == "bootstrap"
            assert r["tags"]["vpp_review_required"] == "true"
        # Round-trip schema + matcher validation on generated stubs
        AssetContextMatcher(stubs_shadow)

        stubs_all = bootstrap_shadow_stubs(ro_db, run_id, include_matched=True)
        assert len(stubs_all["rules"]) == 4


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries
# ---------------------------------------------------------------------------


def test_pillar3_yaml_roundtrip_and_promote_shadow_asset_rule(tmp_path: Path) -> None:
    fixtures = _write_seven_source_fixtures(tmp_path)
    pfh = PermFileHandler(
        logger=_null_logger(),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )

    compiled = compile_inventory_sources(
        [fixtures["aws-ec2"], fixtures["netbox-json"]], source="auto", pfh=pfh
    )
    compiled_with_extras = {
        **compiled,
        "defaults": {"criticality": "medium", "internet_facing": False},
        "decisions": [
            {
                "id": "dec-keep-me",
                "cve_or_rule_id": "CVE-2024-9999",
                "status": "deferred",
                "rationale": "Preserved across promotion.",
            }
        ],
    }

    assets_path = tmp_path / "assets.yaml"
    write_assets_yaml(assets_path, compiled_with_extras, pfh=pfh)

    # Helper key 'stats' must be stripped before persisting YAML
    raw_loaded = YAML(typ="safe", pure=True).load(assets_path.read_text(encoding="utf-8"))
    assert "stats" not in raw_loaded
    assert raw_loaded["version"] == "v2"
    assert len(raw_loaded["decisions"]) == 1

    # Round-trip via AssetContextMatcher.from_file()
    matcher_before = AssetContextMatcher.from_file(assets_path, pfh=pfh)
    assert matcher_before.resolve(ip="198.51.100.77").inventory_status == "unmatched_shadow"
    assert matcher_before.resolve(ip="54.239.28.85").inventory_status == "matched"

    # Promote a shadow asset rule into existing assets.yaml
    saved = promote_shadow_asset_rule(
        assets_path,
        {
            "id": "promoted-shadow-rdp",
            "asset_id": "aid_v2_shadow_rdp",
            "cidrs": ["198.51.100.77/32"],
            "hostnames": ["shadow-rdp.acme.test"],
            "internet_facing": True,
            "criticality": "critical",
            "owner": "incident-response",
            "env": ["prod"],
        },
        pfh=pfh,
    )
    assert saved["tags"]["vpp_source"] == "gui_promoted"

    matcher_after = AssetContextMatcher.from_file(assets_path, pfh=pfh)
    resolved = matcher_after.resolve(ip="198.51.100.77")
    assert resolved.inventory_status == "matched"
    assert resolved.matched_rule_id == "promoted-shadow-rdp"
    assert resolved.internet_facing is True
    assert resolved.declared_criticality == "critical"
    assert resolved.owner == "incident-response"
    assert len(matcher_after.inline_decisions) == 1

    # Re-promoting same rule ID updates in place without duplicating
    rule_count_before = len(matcher_after.rules)
    promote_shadow_asset_rule(
        assets_path,
        {
            "id": "promoted-shadow-rdp",
            "cidrs": ["198.51.100.77/32"],
            "internet_facing": False,
            "criticality": "high",
            "owner": "soc-tier2",
        },
        pfh=pfh,
    )
    matcher_updated = AssetContextMatcher.from_file(assets_path, pfh=pfh)
    assert len(matcher_updated.rules) == rule_count_before
    resolved_u = matcher_updated.resolve(ip="198.51.100.77")
    assert resolved_u.internet_facing is False
    assert resolved_u.declared_criticality == "high"
    assert resolved_u.owner == "soc-tier2"

    # Promoting into a brand-new nonexistent assets.yaml works cleanly
    fresh_path = tmp_path / "new_dir" / "fresh_assets.yaml"
    promote_shadow_asset_rule(
        fresh_path,
        {"id": "first-rule", "cidrs": ["10.99.0.1/32"], "internet_facing": False},
        pfh=pfh,
    )
    fresh_matcher = AssetContextMatcher.from_file(fresh_path, pfh=pfh)
    assert fresh_matcher.resolve(ip="10.99.0.1").matched_rule_id == "first-rule"


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gates
# ---------------------------------------------------------------------------


def test_pillar4_rejects_xxe_doctype_and_entity_nmap_xml(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("CANARY_SECRET_12345", encoding="utf-8")

    payloads = [
        # Local file XXE entity in DOCTYPE internal subset
        (
            f'<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "{secret.as_uri()}">]>\n'
            f'<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
            f'<hostnames><hostname name="&xxe;"/></hostnames></host></nmaprun>'
        ),
        # External SYSTEM DTD
        (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE nmaprun SYSTEM "http://127.0.0.1:9/evil.dtd">\n'
            '<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>'
        ),
        # External PUBLIC DTD
        (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE nmaprun PUBLIC "-//Evil//DTD//EN" "http://127.0.0.1:9/evil.dtd">\n'
            '<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>'
        ),
        # Billion Laughs nested entities
        (
            '<?xml version="1.0"?>\n'
            '<!DOCTYPE nmaprun [<!ENTITY a "lol"><!ENTITY b "&a;&a;&a;&a;">]>\n'
            '<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
            '<hostnames><hostname name="&b;"/></hostnames></host></nmaprun>'
        ),
        # Standalone <!ENTITY declaration
        '<?xml version="1.0"?><!ENTITY xxe SYSTEM "file:///etc/passwd"><nmaprun/>',
    ]

    for idx, xml_text in enumerate(payloads):
        p = tmp_path / f"xxe_{idx}.xml"
        p.write_text(xml_text, encoding="utf-8")
        with pytest.raises(ValueError):
            compile_inventory_sources([p], source="nmap-xml")
        with pytest.raises(ValueError):
            compile_inventory_sources([p], source="auto")


def test_pillar4_rejects_symlink_input_and_symlink_output(tmp_path: Path) -> None:
    real_csv = tmp_path / "real.csv"
    real_csv.write_text("hostname,ip\nweb-01.corp,10.0.0.10\n", encoding="utf-8")
    sym_in = tmp_path / "symlink_input.csv"
    sym_in.symlink_to(real_csv)

    # Symlink input rejected (without pfh AND with pfh even if forbid_symlinks_read=False)
    with pytest.raises(ValueError, match="symlink"):
        compile_inventory_sources([sym_in], source="csv")

    permissive_pfh = PermFileHandler(logger=_null_logger(), forbid_symlinks_read=False)
    with pytest.raises((ValueError, FilePathError), match="symlink"):
        compile_inventory_sources([sym_in], source="csv", pfh=permissive_pfh)

    # Symlinked ancestor directory on input rejected
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "inv.csv").write_text("hostname,ip\nweb-02.corp,10.0.0.11\n", encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir)
    with pytest.raises(ValueError, match="symlink"):
        compile_inventory_sources([link_dir / "inv.csv"], source="csv")

    # Symlink output (intact and broken) rejected by write_assets_yaml & promote_shadow_asset_rule
    target_yaml = tmp_path / "protected.yaml"
    original_content = "version: v2\nrules: []\n"
    target_yaml.write_text(original_content, encoding="utf-8")

    sym_out = tmp_path / "sym_assets.yaml"
    sym_out.symlink_to(target_yaml)
    dangling_out = tmp_path / "dangling_assets.yaml"
    dangling_out.symlink_to(tmp_path / "nonexistent_target.yaml")

    valid_doc = {"version": "v2", "rules": [{"id": "h1", "cidrs": ["10.0.0.1/32"]}]}
    valid_rule = {"id": "h1", "cidrs": ["10.0.0.1/32"]}

    for bad_out in (sym_out, dangling_out):
        with pytest.raises(ValueError, match="symlink"):
            write_assets_yaml(bad_out, valid_doc)
        with pytest.raises(ValueError, match="symlink"):
            promote_shadow_asset_rule(bad_out, valid_rule)

    assert target_yaml.read_text(encoding="utf-8") == original_content


def test_pillar4_strips_ansi_osc_and_control_characters(tmp_path: Path) -> None:
    dirty_json = tmp_path / "dirty_aws.json"
    dirty_json.write_text(
        json.dumps(
            {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "\x1b[31mi-0dirty123\x1b[0m",
                                "State": {"Name": "running"},
                                "PrivateIpAddress": "10.9.9.9",
                                "PrivateDnsName": "\x1b]0;pwned\x07web-clean\x00.corp.local\x1b[0m",
                                "Tags": [
                                    {"Key": "Owner", "Value": "\x1b[31msec-ops\x1b[0m\r\n\x07"},
                                    {"Key": "\x1b]2;badkey\x1b\\team_note", "Value": "line1\nline2\x00\x1f"},
                                ],
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    dirty_csv = tmp_path / "dirty.csv"
    dirty_csv.write_bytes(
        b"hostname,ip,owner,tags\n"
        b"\x1b[33mcsv-host\x00.corp.local\x1b[0m,10.9.9.10,\x1b]0;title\x07alice\x07,\x1b[31mdept=eng\x1b[0m\n"
    )

    res = compile_inventory_sources([dirty_json, dirty_csv], source="auto")
    assert len(res["rules"]) == 2

    serialized = json.dumps(res["rules"])
    for forbidden in ("\\u001b", "\\u0007", "\\u0000", "\\u001f", "\\r", "\\n"):
        assert forbidden not in serialized

    aws_r = next(r for r in res["rules"] if r["tags"]["vpp_source"] == "aws-ec2")
    assert aws_r["id"] == "aws-i-0dirty123"
    assert "web-clean.corp.local" in aws_r["hostnames"]
    assert aws_r["owner"] == "sec-ops"
    assert aws_r["tags"]["team_note"] == "line1 line2"

    csv_r = next(r for r in res["rules"] if r["tags"]["vpp_source"] == "csv")
    assert csv_r["hostnames"] == ["csv-host.corp.local"]
    assert csv_r["owner"] == "alice"
    assert csv_r["tags"]["dept"] == "eng"

    # promote_shadow_asset_rule also strips ANSI/OSC/control characters
    out_yaml = tmp_path / "promoted_clean.yaml"
    promoted = promote_shadow_asset_rule(
        out_yaml,
        {
            "id": "\x1b[31mpromoted-1\x1b[0m",
            "hostnames": ["\x1b]0;evil\x07app.corp.local"],
            "owner": "bob\x07\x1b[0m",
            "tags": {"note": "hello\x1b[32mworld\x1b[0m"},
        },
    )
    assert promoted["id"] == "promoted-1"
    assert promoted["hostnames"] == ["app.corp.local"]
    assert promoted["owner"] == "bob"
    assert promoted["tags"]["note"] == "helloworld"


def test_pillar4_rejects_schema_invalid_rules(tmp_path: Path) -> None:
    assets_path = tmp_path / "assets.yaml"
    assets_path.write_text("version: v2\nrules:\n  - id: ok-1\n    cidrs:\n      - 10.0.0.1/32\n", encoding="utf-8")
    before_text = assets_path.read_text(encoding="utf-8")

    invalid_rules: List[Dict[str, Any]] = [
        {"id": "   "},  # whitespace-only ID
        {"id": "x" * 129},  # exceeds maxLength 128
        {"id": "bad-extra", "unexpected_field": True},  # additionalProperties: false
        {"id": "bad-crit", "criticality": "ultra-mega"},  # invalid enum
        {"id": "bad-facing", "internet_facing": "yes"},  # must be bool or null
        {"id": "bad-cidr", "cidrs": ["999.999.999.999/99"]},  # invalid CIDR
        {"id": "bad-tags", "tags": {"count": 42}},  # tag values must be strings
    ]

    for bad_rule in invalid_rules:
        with pytest.raises(ValueError):
            promote_shadow_asset_rule(assets_path, bad_rule)
        with pytest.raises(ValueError):
            write_assets_yaml(tmp_path / "should_not_write.yaml", {"version": "v2", "rules": [bad_rule]})

    # Existing file untouched and invalid target file never created
    assert assets_path.read_text(encoding="utf-8") == before_text
    assert not (tmp_path / "should_not_write.yaml").exists()

    # merge_compiled_rules also rejects schema-invalid compiled rules
    with pytest.raises(ValueError):
        merge_compiled_rules({"version": "v2", "rules": []}, [{"id": "bad", "unknown_prop": 1}])


# ---------------------------------------------------------------------------
# Phase 4 Regression Gates (FV-01 & FV-05)
# ---------------------------------------------------------------------------


def test_fv01_fail_closed_locking_no_fd_leak_and_atomic_pfh_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assets_path = tmp_path / "assets.yaml"
    original_yaml = "version: v2\nrules:\n  - id: orig-rule\n    cidrs:\n      - 10.0.0.1/32\n"
    assets_path.write_text(original_yaml, encoding="utf-8")

    # 1. Fail closed when fcntl.flock raises OSError, close lock FD (zero FD leak), and leave file untouched
    if assets_context_mod.fcntl is not None:
        seen_fds: List[int] = []

        def _failing_flock(fd: int, _op: int) -> None:
            seen_fds.append(fd)
            raise OSError(errno.ENOLCK, "simulated flock failure")

        monkeypatch.setattr(assets_context_mod.fcntl, "flock", _failing_flock)
        with pytest.raises(OSError, match="simulated flock failure"):
            promote_shadow_asset_rule(
                assets_path,
                {"id": "blocked-rule", "cidrs": ["10.1.2.3/32"]},
            )
        assert len(seen_fds) == 1
        with pytest.raises(OSError) as fd_exc:
            os.fstat(seen_fds[0])
        assert fd_exc.value.errno == errno.EBADF
        assert assets_path.read_text(encoding="utf-8") == original_yaml
        monkeypatch.undo()

    # 2. Works cleanly when parent directory does not yet exist (creates parent + acquires lock)
    nested_assets = tmp_path / "missing_parent" / "sub" / "assets.yaml"
    assert not nested_assets.parent.exists()
    saved_nested = promote_shadow_asset_rule(
        nested_assets,
        {"id": "nested-rule", "cidrs": ["10.9.8.7/32"], "internet_facing": False},
    )
    assert saved_nested["id"] == "nested-rule"
    assert nested_assets.is_file()
    if assets_context_mod.fcntl is not None:
        assert (nested_assets.parent / f".{nested_assets.name}.lock").is_file()

    # 3. Supports hold_lock=False when caller holds outer locked_yaml_file without deadlocking
    with locked_yaml_file(nested_assets, label="Assets Config"):
        saved_inner = promote_shadow_asset_rule(
            nested_assets,
            {"id": "inner-rule", "cidrs": ["10.9.8.8/32"], "internet_facing": True},
            hold_lock=False,
        )
    assert saved_inner["id"] == "inner-rule"
    assert len(AssetContextMatcher.from_file(nested_assets).rules) == 2

    # 4. write_assets_yaml(..., pfh=pfh) writes atomically via temp + os.replace;
    #    on os.replace OSError, original file remains uncorrupted and temp file is cleaned up
    pfh = PermFileHandler(
        logger=_null_logger(),
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )

    def _failing_replace(_src: Any, _dst: Any) -> None:
        raise OSError(errno.EIO, "simulated atomic replace failure")

    monkeypatch.setattr(assets_context_mod.os, "replace", _failing_replace)
    with pytest.raises(OSError, match="simulated atomic replace failure"):
        write_assets_yaml(
            assets_path,
            {"version": "v2", "rules": [{"id": "replacement-rule", "cidrs": ["10.0.0.2/32"]}]},
            pfh=pfh,
        )
    assert assets_path.read_text(encoding="utf-8") == original_yaml
    assert [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_fv05a_merge_purges_stale_selector_indexes_on_rotation() -> None:
    existing_doc: Dict[str, Any] = {
        "version": "v2",
        "rules": [
            {
                "id": "aws-i-001",
                "cidrs": ["10.0.1.10/32"],
                "hostnames": ["old-app.corp.local"],
                "internet_facing": False,
                "tags": {"vpp_source": "aws-ec2"},
            }
        ],
    }
    compiled_rules: List[Dict[str, Any]] = [
        # C1 rotates aws-i-001 to a new IP & hostname
        {
            "id": "aws-i-001",
            "cidrs": ["10.0.1.99/32"],
            "hostnames": ["new-app.corp.local"],
            "internet_facing": False,
            "tags": {"vpp_source": "aws-ec2"},
        },
        # C2 is a distinct host reusing the old IP & hostname evicted from aws-i-001
        {
            "id": "aws-i-002",
            "cidrs": ["10.0.1.10/32"],
            "hostnames": ["old-app.corp.local"],
            "internet_facing": True,
            "tags": {"vpp_source": "aws-ec2"},
        },
    ]

    merged, stats = merge_compiled_rules(existing_doc, compiled_rules, overwrite_pinned=False)
    assert stats["updated"] == 1
    assert stats["added"] == 1
    assert len(merged["rules"]) == 2

    by_id = {r["id"]: r for r in merged["rules"]}
    assert by_id["aws-i-001"]["cidrs"] == ["10.0.1.99/32"]
    assert by_id["aws-i-001"]["hostnames"] == ["new-app.corp.local"]
    assert by_id["aws-i-002"]["cidrs"] == ["10.0.1.10/32"]
    assert by_id["aws-i-002"]["hostnames"] == ["old-app.corp.local"]


def test_fv05b_audit_detects_selector_drift_when_rule_id_still_exists(tmp_path: Path) -> None:
    db_path = tmp_path / "drift_ws.vpp.db"
    run_id = "run-drift-210"

    with VppDatabase(db_path) as db:
        ensure_run(db, run_id)
        db.execute(
            """
            INSERT INTO assets (
                run_id, asset_id, canonical_key, hostname, ip_address, target_uri,
                image_or_repo, os, declared_criticality, derived_criticality,
                internet_facing, owner, env_tags_json, inventory_status,
                matched_rule_id, open_ports_json
            ) VALUES
                (?, 'aid_v2_still_ok', 'host=ok.corp|ip=10.20.9.10', 'ok.corp', '10.20.9.10', NULL, NULL, 'Linux', 'high', 'high', FALSE, 'infra', '[]', 'matched', 'rule-corp', '[]'),
                (?, 'aid_v2_drifted', 'host=drifted.corp|ip=10.20.1.50', 'drifted.corp', '10.20.1.50', NULL, NULL, 'Linux', 'high', 'high', FALSE, 'infra', '[]', 'matched', 'rule-corp', '[443]')
            """,
            [run_id, run_id],
        )

    # Narrow rule-corp so it STILL exists in assets.yaml, but only covers 10.20.9.0/24
    narrowed_matcher = AssetContextMatcher(
        {
            "version": "v2",
            "rules": [
                {"id": "rule-corp", "cidrs": ["10.20.9.0/24"], "internet_facing": False, "owner": "infra"},
            ],
        }
    )

    # Narrow rule-corp further so it matches 0 assets in the run
    empty_match_matcher = AssetContextMatcher(
        {
            "version": "v2",
            "rules": [
                {"id": "rule-corp", "cidrs": ["10.20.99.0/24"], "internet_facing": False, "owner": "infra"},
            ],
        }
    )

    with VppDatabase(db_path, read_only=True) as ro_db:
        audit = audit_assets_against_db(ro_db, run_id, asset_matcher=narrowed_matcher)
        assert audit["matched_assets"] == 1
        assert audit["shadow_assets_count"] == 1
        assert audit["coverage_pct"] == 50.0
        assert audit["stale_rule_ids"] == []
        drifted = audit["shadow_assets"][0]
        assert drifted["asset_id"] == "aid_v2_drifted"
        assert drifted["inventory_status"] == "unmatched_shadow"
        assert drifted["matched_rule_id"] is None
        assert drifted["selector_drift"] is True
        assert drifted["previous_matched_rule_id"] == "rule-corp"

        audit_stale = audit_assets_against_db(ro_db, run_id, asset_matcher=empty_match_matcher)
        assert audit_stale["matched_assets"] == 0
        assert audit_stale["shadow_assets_count"] == 2
        assert audit_stale["stale_rule_ids"] == ["rule-corp"]


def test_fv05c_promote_rejects_empty_and_colliding_sanitized_tag_keys(tmp_path: Path) -> None:
    assets_path = tmp_path / "assets.yaml"
    original_yaml = "version: v2\nrules:\n  - id: keep-1\n    cidrs:\n      - 10.0.0.1/32\n"
    assets_path.write_text(original_yaml, encoding="utf-8")

    # Empty key after ANSI/whitespace stripping
    for empty_key_rule in (
        {"id": "empty-ansi-tag", "cidrs": ["10.0.0.2/32"], "tags": {"\x1b[31m": "val"}},
        {"id": "empty-ws-tag", "cidrs": ["10.0.0.2/32"], "tags": {"   ": "val"}},
    ):
        with pytest.raises(ValueError, match="tag key must not be empty"):
            promote_shadow_asset_rule(assets_path, empty_key_rule)

    # Colliding keys after ANSI/control stripping
    for colliding_rule in (
        {"id": "collide-nul", "cidrs": ["10.0.0.3/32"], "tags": {"env": "prod", "env\x00": "dev"}},
        {"id": "collide-ansi", "cidrs": ["10.0.0.3/32"], "tags": {"\x1b[31mvpp_source": "spoof", "vpp_source": "real"}},
    ):
        with pytest.raises(ValueError, match="colliding tag key"):
            promote_shadow_asset_rule(assets_path, colliding_rule)

    # ANSI + whitespace collapsing rule ID to empty string fails closed
    with pytest.raises(ValueError, match="schema validation failed at id"):
        promote_shadow_asset_rule(assets_path, {"id": "\x1b[31m   \x1b[0m", "cidrs": ["10.0.0.4/32"]})

    assert assets_path.read_text(encoding="utf-8") == original_yaml
