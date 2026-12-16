# VulnParse-Pin v2.2.0-rc1 — Per-Source Parser, Fusion, Overlay & CMDB Benchmark Report

> **Plain-English Summary:** Real security teams never rely on a single scanner. This report measures every individual input path in VulnParse-Pin `v2.2.0-rc1` on real Linux hardware—**11 finding parser streams** across 9 scanner/cloud formats, **9-format + cloud OCSF fusion**, **4 governance/VEX/threat-intel overlays**, and all **11 `vpp assets compile` CMDB & cloud inventory compilers**—so engineers can see exact throughput, completeness, memory overhead, and schema validation guarantees for the tools they actually run.

Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)

---

## Hardware & Harness Profile

| Property | Measured Value |
| :--- | :--- |
| VulnParse-Pin Version | `2.2.0-rc1` |
| Platform & Architecture | `Linux (x86_64)` |
| Python Runtime | `3.12.16` |
| CPUs / System RAM | `12` CPUs / `31 GiB` rounded (`32 GB` host class) |
| Deterministic PRNG Seed | `20260220` |
| Rows per Finding Stream | `5,000` (`55,000` total raw findings across `11` streams) |
| Records per CMDB Compiler | `2,000` (`22,000` total asset records across `11` compilers) |

---

## 1. Finding Format Parsers (11 Streams Across 9 Formats)

Each stream runs through `SchemaDetector`, streaming `iter_batches()` parsing/normalization, asset correlation, and DuckDB ingestion:

- **100% Auto-Detection & Completeness:** Every single one of the `11` streams matched its expected format (`format_matched: true`) and achieved **`1.0000` extraction completeness** (`55,000 / 55,000` raw findings, `0` silent drops).
- **Throughput Span:** Tabular CSV exports run fastest (`qualys-csv` at **`37,983.69` findings/s**), while XML, SARIF, JSONL, and cloud OCSF streams sustain **`7,687.66`–`25,257.16` findings/s** with `<= 13.405 ms` schema detection.
- **Provenance & Signal Reliability Preserved:** Network probes (`0.80`), cloud CSPM OCSF (`0.85`), credentialed host/DAST (`1.00`), and mixed SARIF container/SAST streams (`0.55..0.90`) retain their exact detection modes and reliability scores through DuckDB ingestion.

| Source Stream | Detected Format | Input Size (Bytes) | Ingested / Expected | Completeness | Detect (ms) | Parse (s) | DuckDB (s) | Total (s) | Findings/s | MiB/s | Unique | Assets | Modes | Reliability | RSS Delta (MiB) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :---: | ---: |
| `nessus-xml` | `nessus-xml` | `3,359,391` | `5,000 / 5,000` | `1.0000` | `2.657` | `0.1449` | `0.0781` | `0.2230` | `22,417.08` | `14.364` | `3,000` | `24` | `credentialed_host` | `1.00..1.00` | `73.457` |
| `nessus-csv` | `nessus-csv` | `1,878,082` | `5,000 / 5,000` | `1.0000` | `3.443` | `0.0632` | `0.0767` | `0.1399` | `35,744.77` | `12.804` | `3,000` | `24` | `credentialed_host` | `1.00..1.00` | `40.367` |
| `openvas-xml` | `openvas-xml` | `4,185,734` | `5,000 / 5,000` | `1.0000` | `12.330` | `0.5763` | `0.0741` | `0.6504` | `7,687.66` | `6.138` | `3,000` | `24` | `credentialed_host` | `1.00..1.00` | `27.566` |
| `qualys-xml` | `qualys-xml` | `3,270,585` | `5,000 / 5,000` | `1.0000` | `11.445` | `0.4437` | `0.0760` | `0.5197` | `9,620.64` | `6.001` | `3,000` | `24` | `credentialed_host` | `1.00..1.00` | `20.391` |
| `qualys-csv` | `qualys-csv` | `1,896,804` | `5,000 / 5,000` | `1.0000` | `2.074` | `0.0549` | `0.0767` | `0.1316` | `37,983.69` | `13.742` | `3,000` | `24` | `credentialed_host` | `1.00..1.00` | `24.168` |
| `nmap-xml` | `nmap-xml` | `1,264,807` | `5,000 / 5,000` | `1.0000` | `13.405` | `0.1258` | `0.0721` | `0.1980` | `25,257.16` | `6.093` | `3,000` | `24` | `network_probe` | `0.80..0.80` | `21.340` |
| `sarif-2.1.0` | `sarif-2.1.0` | `2,392,924` | `5,000 / 5,000` | `1.0000` | `1.984` | `0.1296` | `0.0855` | `0.2150` | `23,250.89` | `10.612` | `3,600` | `24` | `sca_container, static_sast` | `0.55..0.90` | `24.055` |
| `nuclei-jsonl` | `nuclei-jsonl` | `2,926,454` | `5,000 / 5,000` | `1.0000` | `0.839` | `0.1206` | `0.1520` | `0.2726` | `18,343.46` | `10.239` | `3,000` | `24` | `active_dast` | `1.00..1.00` | `20.969` |
| `ocsf-2002-json` | `ocsf` | `5,844,256` | `5,000 / 5,000` | `1.0000` | `1.165` | `0.5196` | `0.0891` | `0.6088` | `8,213.45` | `9.156` | `3,000` | `24` | `cloud_cspm` | `0.85..0.85` | `33.629` |
| `ocsf-mixed-jsonl` | `ocsf` | `5,518,506` | `5,000 / 5,000` | `1.0000` | `0.974` | `0.4956` | `0.0789` | `0.5745` | `8,703.02` | `9.161` | `2,040` | `24` | `cloud_cspm` | `0.85..0.85` | `25.395` |
| `ocsf-mixed-jsonl-gz` | `ocsf` | `561,126` | `5,000 / 5,000` | `1.0000` | `0.978` | `0.5187` | `0.0794` | `0.5980` | `8,360.59` | `0.895` | `2,040` | `24` | `cloud_cspm` | `0.85..0.85` | `27.754` |

---

## 2. Cross-Scanner + Cloud OCSF 9-Format Multi-Source Fusion

To verify that multi-scanner consolidation stays fast and accurate when host, container, web, network, and cloud CSPM (AWS/GCP/Azure OCSF) feeds overlap, Section 2 ingests all 9 formats together into one workspace, runs the full 10-pass v2 DuckDB pipeline (`--profile bod-26-04`), verifies NAT/shadow anti-merge protection, and compacts the DuckDB WAL.

| Fusion Metric | Verified Value | Operational Meaning |
| :--- | ---: | :--- |
| Formats Fused Together | `9` | All 9 supported scanner & cloud OCSF formats unified in one run. |
| Raw Findings Ingested | `3,247` | Overlapping multi-scanner and cloud detections across shared assets. |
| Unique Canonical Findings | `367` | Consolidated backlog after deterministic deduplication (`360` cross-scanner fused rows). |
| Duplicates Collapsed | `2,880` (`88.7%`) | Nearly 9 out of 10 overlapping alerts collapsed automatically without losing provenance. |
| False Merges (NAT / Shadow Traps) | `0` (`0.0000`) | Zero distinct hosts behind shared IPs or shadow assets were mistakenly merged. |
| Cloud Assets Correlated (AWS/GCP/Azure) | `3` (`1.0000`) | 100% accurate correlation between OCSF cloud resource UIDs and host scanner telemetry. |
| End-to-End Timing (Ingest / Full Pipeline) | `0.3138s` / `0.3794s` | Sub-second 9-format fusion and full 10-pass scoring/triage/remediation DAG. |
| Post-Checkpoint WAL Size | `0 B` | DuckDB WAL flushed cleanly to zero bytes after commit. |

---

## 3. Governance, VEX & Extended Threat-Intelligence Overlays

Section 3 benchmarks the four governance and extended threat-intelligence overlays introduced or expanded in `v2.2.0`:

| Overlay Source | Workload Tested | Measured Latency | Throughput | Security & Governance Verification |
| :--- | :--- | ---: | ---: | :--- |
| **OpenVEX 0.2.0** (`openvex-0.2.0`) | `500` VEX statements | `12.687 ms` | `39,411.40` statements/s | `conflict_overrides_verified: True` (`VEX_CONFLICT_OVERRIDE` blocks unsafe `not_affected` claims) |
| **CycloneDX VEX 1.5** (`cyclonedx-vex-1.5`) | `500` VEX statements | `12.508 ms` | `39,975.17` statements/s | PURL / BOM reference matching verified offline |
| **GitOps Overlays** (`assets.d/` + `decisions.d/`) | `100` YAML fragments (`200` entries) | `226.794 ms` | `440.93` fragments/s | `conflict_detection_verified: True` (fail-closed duplicate-ID conflict detection) |
| **VulnCheck KEV++ & ENISA EUVD SQLite** (`vulncheck-euvd-sqlite`) | `5,000` CVE records | build+sign `42.576 ms`, lookup `109.790 ms` | `45,541.30` lookups/s | `hmac_verified: True` (HMAC-signed local SQLite cache) |

---

## 4. CMDB & Cloud Inventory Compilers (`vpp assets compile`, 11 Sources)

All `11` supported CMDB, EDR, cloud, and discovery inventory formats were tested with `2,000` records each under both `source="auto"` sniffing and explicit compilation, then validated against the Draft 2020-12 `assets.schema.json` contract:

- **11/11 Auto-Detected & Schema-Valid:** Every source compiled `2,000 -> 2,000` valid asset rules in `520.690 ms` or less (ranging from **`7,899.12` records/s** on `nmap-xml` to **`3,841.06` records/s** on deeply nested `crowdstrike-hosts-json`).

| Inventory Source | Auto-Detected As | Input Size (Bytes) | Records In | Rules Out | Compile (ms) | Records/s | Schema Valid |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :---: |
| `netbox-json` | `netbox-json` | `695,805` | `2,000` | `2,000` | `403.387` | `4,958.02` | PASS |
| `netbox-csv` | `netbox-csv` | `244,949` | `2,000` | `2,000` | `324.096` | `6,171.00` | PASS |
| `aws-ec2` | `aws-ec2` | `994,253` | `2,000` | `2,000` | `487.537` | `4,102.25` | PASS |
| `gcp-compute` | `gcp-compute` | `828,537` | `2,000` | `2,000` | `423.118` | `4,726.82` | PASS |
| `azure-vm` | `azure-vm` | `966,230` | `2,000` | `2,000` | `426.830` | `4,685.71` | PASS |
| `servicenow-json` | `servicenow-json` | `896,231` | `2,000` | `2,000` | `500.903` | `3,992.79` | PASS |
| `qualys-asset-xml` | `qualys-asset-xml` | `651,011` | `2,000` | `2,000` | `476.666` | `4,195.81` | PASS |
| `qualys-asset-json` | `qualys-asset-json` | `480,941` | `2,000` | `2,000` | `426.925` | `4,684.66` | PASS |
| `crowdstrike-hosts-json` | `crowdstrike-hosts-json` | `917,787` | `2,000` | `2,000` | `520.690` | `3,841.06` | PASS |
| `csv` | `csv` | `200,278` | `2,000` | `2,000` | `322.660` | `6,198.47` | PASS |
| `nmap-xml` | `nmap-xml` | `763,011` | `2,000` | `2,000` | `253.193` | `7,899.12` | PASS |

---

## Reproducing Locally (100% Offline)

```bash
# Execute the full deterministic per-source benchmark harness offline
python3 benchmarks/bench_per_source.py --json-out per_source_results.json --markdown-out per_source_results.md

# Compile any supported CMDB or cloud inventory export into validated assets.yaml
vpp assets compile inventory_export.json --source auto -o assets.yaml

# Ingest multi-scanner + cloud OCSF streams with OpenVEX and GitOps overlays offline
vpp scan scans/trivy.sarif scans/cloud_ocsf.jsonl.gz --assets assets.d/ --decisions decisions.d/ --vex app.openvex.json --profile bod-26-04 --offline --db .vpp.db
```
