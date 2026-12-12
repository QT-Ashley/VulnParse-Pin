# Accuracy and Validation Benchmarks

VulnParse-Pin `v2.2.0` backs its triage, scoring, deduplication, and closed-loop remediation claims with an offline-reproducible **4-layer validation campaign**. Instead of relying on synthetic single-scanner happy paths or static CVSS comparisons, every release gate checks temporal generalization, cross-scanner precision, million-row lifecycle scaling, and real end-to-end patching.

> [!NOTE]
> All Layer 1 and Layer 2 numbers below come directly from the tracked benchmark scorecard at [`benchmarks/accuracy/accuracy_scorecard.json`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/benchmarks/accuracy/accuracy_scorecard.json) (`suite: vpp_accuracy_benchmark_v22`, `overall_gates.passed: true`). For the historical `v2.0` 12-table baseline and legacy `v1.x` runs, see [Benchmarks](Benchmarks.md); for model weights and calibration mechanics, see [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md).

---

## Summary of the 4 Validation Layers

| Layer | What It Measures | Key Verified Result (`v2.2.0`) |
| --- | --- | --- |
| **Layer 1: Temporal Backtest** | Can Pre-KEV and composite risk scores predict real CISA KEV breakouts on unseen future CVEs without data leakage? | **46.03% fewer alerts** at 80% recall (**39.18%** at 90% recall) vs. `CVSS >= 7.0`; `roc_auc: 1.0`, `pr_auc: 1.0`, Brier `0.002663` / `0.002494` |
| **Layer 2: 8-Scanner Ground-Truth Corpus** | Does `vpp` extract every finding without silent drops, merge multi-NIC duplicates without false NAT merges, and enforce VEX/OCSF/SAST/BOD 26-04 rules? | **1.0 extraction** (`23/23` Wave 1 + `13/13` Wave 2), **1.0 dedup F1** (`0.0` false merges), **7/7** BOD 26-04 SLAs, **VERIFIED_CLOSED** handoff, **3/3** OCSF & **2/2** VEX |
| **Layer 3: 32 GB Scale Lifecycle** | Can a single Linux host ingest, checkpoint, generate a handoff, query read-only, render dossiers, and verify closure up to 1,000,000 raw findings? | **1,000,000 raw** (`560,706` unique) full lifecycle in **12,280.70 MiB** Peak RSS (`723.26 MiB` `.vpp.db`, WAL `0 -> 0 B`, `VERIFIED_CLOSED`) |
| **Layer 4: 15-Service Closed-Loop Fleet** | Do live multi-scanner Wave 1 scans, `RemediationHandoff@1.0` contracts, real patching, and Wave 2 scans close findings cleanly end-to-end? | **15 isolated services** across segmented subnets verified `VERIFIED_CLOSED` via `vpp diff --verify-handoff` |

---

## Layer 1: Strict No-Lookahead Temporal Backtest

To verify that VulnParse-Pin's Pre-KEV and composite prioritization models generalize forward in time—rather than memorizing known CISA KEV entries—Layer 1 trains strictly on older CVEs (`2020–2024`) and evaluates on future unseen CVEs (`2025–2026`). Crucially, `in_kev` is excluded from model features (`in_kev_excluded_from_features: true`), guaranteeing zero target leakage.

### Reproduce Offline

```bash
python benchmarks/accuracy/run_accuracy_suite.py --cutoff-year 2025 --strict
```

### Temporal Split Integrity

| Property | Measured Value |
| --- | --- |
| Cutoff Year | `2025` (`strict_chronological_order: true`) |
| Training Split (`2020–2024`) | `192` unique CVEs (`44` positive / `148` negative) |
| Evaluation Split (`2025–2026`) | `534` unique CVEs (`246` positive / `288` negative) |
| CVE Overlap Between Train & Eval | `0` |
| `in_kev` Feature Leakage | `0` (`in_kev_excluded_from_features: true`) |
| Training Backend & ACI Temporal | `pure_python`, `aci_temporal_enabled: true` |
| Corpus Manifest SHA-256 | `3032bc00be8619c7ea42e96e82c81250c364d34fdaf4cf34139153e37ee1366b` |

### Alert-Volume Reduction & Calibration Scorecard

| Model / Baseline | Alerts Fired | Recall | Precision | F1 | ROC-AUC | PR-AUC | Brier Score | ECE (10-bin) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`vpp_composite`** (threshold `0.5`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | `0.002663` | `0.037274` |
| **`vpp_pre_kev`** (threshold `0.5`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | `0.002494` | `0.040083` |
| `baseline_cvss_7` (`CVSS >= 7.0`) | `365` | `0.853659` | `0.575342` | `0.687398` | `0.698404` | `0.666463` | — | — |
| `baseline_cvss_9` (`CVSS >= 9.0`) | `106` | `0.296748` | `0.688679` | `0.414773` | `0.698404` | `0.666463` | — | — |
| `baseline_epss_10` (`EPSS >= 0.10`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | — | — |
| `baseline_epss_50` (`EPSS >= 0.50`) | `98` | `0.398374` | `1.0` | `0.569767` | `1.0` | `1.0` | — | — |

At fixed recall operating points, `vpp_composite` and `vpp_pre_kev` substantially cut analyst noise compared to traditional CVSS triage:

- **At 80% recall:** `197` alerts needed vs. `365` for `CVSS >= 7.0` (**46.03% alert-volume reduction**) and `317` for CVSS rank ordering (**37.85% reduction**).
- **At 90% recall:** `222` alerts needed vs. `365` for `CVSS >= 7.0` (**39.18% alert-volume reduction**) and `510` for CVSS rank ordering (**56.47% reduction**).
- **Zero confusion errors at `0.5`:** `tp: 246`, `tn: 288`, `fp: 0`, `fn: 0` across all `534` held-out CVEs.

> [!NOTE]
> These figures measure strict temporal generalization on the offline reference dataset (`corpus_manifest_sha256` above). In `benchmarks/ml/corpus/`—a curated offline reference dataset—`EPSS >= 0.10` (`baseline_epss_10`) also separates the `246` positives across the `534` held-out CVEs cleanly, whereas newly disclosed or pre-enrichment production feeds exhibit higher EPSS overlap. That is why Layer 1 verifies temporal no-lookahead integrity, probability calibration (`ECE 0.037–0.040`), and CVSS alert-volume reduction (`46.03%` at 80% recall) alongside Layers 2–4 multi-scanner ground truth and live fleet verification. Because real-world enterprise vulnerability mixes vary, teams should periodically re-evaluate thresholds against local historical feeds using `vpp ml eval` and `vpp ml calibrate`.

---

## Layer 2: Labeled 8-Scanner Ground-Truth Corpus

Layer 2 runs the full ingestion, enrichment, scoring, triage, deferral, and handoff pipeline (`--profile bod-26-04`, `ml_mode: active`) against a hand-labeled ground-truth corpus (`benchmarks/accuracy/corpus/`, manifest SHA-256 `3baa55671b89dd9ec6c8b175ad68bf29439865d04201f757a3abb5564c2c73e6`) covering all 8 primary scanner formats plus OCSF and VEX extensions.

### Extraction Completeness (`1.0` Across Wave 1 and Wave 2)

Zero findings were silently dropped (`wave1_silent_drops: 0`, `wave2_silent_drops: 0`), and every file's format was auto-detected accurately:

| Scanner Format | Wave 1 Fixture | Wave 1 Expected / Actual | Wave 2 Fixture | Wave 2 Expected / Actual | Completeness |
| --- | --- | :---: | --- | :---: | :---: |
| `nessus-xml` | `nessus_gt.nessus` | `5 / 5` | `wave2_patched/nessus_gt.nessus` | `3 / 3` | `1.0` |
| `openvas-xml` | `openvas_gt.xml` | `3 / 3` | `wave2_patched/openvas_gt.xml` | `1 / 1` | `1.0` |
| `qualys-xml` | `qualys_gt.xml` | `3 / 3` | `wave2_patched/qualys_gt.xml` | `1 / 1` | `1.0` |
| `nmap-xml` | `nmap_gt.xml` | `2 / 2` | `wave2_patched/nmap_gt.xml` | `2 / 2` | `1.0` |
| `sarif-2.1.0` | `sarif_gt.sarif` | `3 / 3` | `wave2_patched/sarif_gt.sarif` | `1 / 1` | `1.0` |
| `nuclei-jsonl` | `nuclei_gt.jsonl` | `3 / 3` | `wave2_patched/nuclei_gt.jsonl` | `1 / 1` | `1.0` |
| `nessus-csv` | `nessus_gt.csv` | `2 / 2` | `wave2_patched/nessus_gt.csv` | `2 / 2` | `1.0` |
| `qualys-csv` | `qualys_gt.csv` | `2 / 2` | `wave2_patched/qualys_gt.csv` | `2 / 2` | `1.0` |
| **Total** | **8 formats** | **`23 / 23`** | **8 formats** | **`13 / 13`** | **`1.0`** |

### Deduplication Precision, Multi-NIC Merges & Non-Merge Traps

`23` raw Wave 1 findings collapsed deterministically into `16` unique canonical findings (`dedup_f1: 1.0`, `precision: 1.0`, `recall: 1.0`, `false_merge_rate: 0.0`, `tp_pairs: 17`, `tn_pairs: 5`, `fp_pairs: 0`, `fn_pairs: 0`):

- **Positive multi-NIC / cross-scanner merges (3/3 passed):**
  - `merge_edge_gw_log4shell_multi_nic`: Collapsed `6` detections (`nessus-xml`, `nmap-xml`, `nuclei-jsonl`, `openvas-xml`, `qualys-xml`, `sarif-2.1.0`) across multiple interfaces on `edge-gw` into `1` canonical finding.
  - `merge_internal_app_vpn_kev`: Merged `openvas-xml` + `qualys-xml` (`source_count: 2` -> `1` finding).
  - `merge_internal_db_wire_dos`: Merged `nessus-xml` + `qualys-csv` (`source_count: 2` -> `1` finding).
- **Adversarial non-merge traps (3/3 passed):**
  - `trap_nat_shared_ip_distinct_fqdn`: Two distinct shadow hosts behind a shared NAT IP (`tenant-a.nat.bench.test` and `tenant-b.nat.bench.test`) with the same CVE stayed separate (`2` distinct assets, `2` distinct findings).
  - `trap_same_host_port_distinct_cves`: Same host and port carrying different CVEs stayed separate (`3` distinct findings).
  - `trap_same_host_distinct_track_b`: Distinct Track B exposures on the same host stayed separate (`2` distinct findings).

### Governance, Provenance & Extension Gates

| Validation Gate | Target / Threshold | Measured Result |
| --- | --- | --- |
| **CVSS Provenance Tiers** | `>= 1.0` (`5` tiers) | **`5 / 5` (`1.0`)** — `NVD` (`7.5`), `CNA` (`8.1`), `GHSA` (`7.5`), `OSV` (`7.8`), `Scanner-Supplied` (`5.3`) |
| **Negation & SAST P1-Cap Guardrails** | `>= 1.0` (`2` checks) | **`2 / 2` (`1.0`)** — negated advisory `CVE-2024-90004` (`negated_false_positive_prob: 0.9924`, `applied_uplift: 0.0`, `P2`); `static_sast` (`signal_reliability: 0.55`) capped at `P2` (`60-day`) |
| **CISA BOD 26-04 SLA Mapping** | `>= 1.0` (`7` cases) | **`7 / 7` (`1.0`)** — `3-day + Forensic Triage` (`CVE-2021-44228`, `CVE-2024-3094`), `14-day` (`CVE-2024-21762`), and `60-day` (`4` P2 cases) |
| **Deferral & Stale-Assumption Detection** | `>= 1.0` (`2` cases) | **`2 / 2` (`1.0`)** — `dec-internal-curl-valid` -> `deferred_valid`; `dec-edge-xz-stale` (`CVE-2024-3094`) -> `deferred_invalidated` |
| **Closed-Loop Handoff Verification** | `>= 1.0` | **`1.0` (`VERIFIED_CLOSED`)** — `goal: clear-kev` (`hof_v1_f957eb0e6b3e62ec`), `5 / 5` findings closed across `4` CVEs, `0` remaining, `0` new P1/KEV |
| **OCSF Extension Fixtures** | All pass | **`3 / 3` passed** (`2002` Vulnerability Finding & `2003` Compliance Finding) |
| **VEX Extension Fixtures** | All pass | **`2 / 2` passed** (OpenVEX v0.2.0 & CycloneDX VEX with `VEX_CONFLICT_OVERRIDE` governance) |

---

## Layer 3: 32 GB Linux Full-Lifecycle Scale Benchmarks

Layer 3 exercises the complete `v2.2.0` lifecycle—not just ingestion—using `benchmarks/bench_scale.py --lifecycle` under `--profile bod-26-04`. Each scale point runs in an isolated subprocess on a **32 GB Linux host** (`Linux 6.12 x86_64`, Python `3.12.16`, 12 CPUs) and covers:

1. **Wave 1 Ingestion + Enrichment + Full Pass DAG** (including `ACI@3.0`, `Scoring@3.0`, `Triage@2.0`, and `Remediation@1.0`).
2. **Post-Commit DuckDB WAL Checkpoint** (`VppDatabase.checkpoint()` flushing WAL cleanly back to `0 B`).
3. **`RemediationHandoff@1.0` Generation** (cryptographically sealed contract covering top remediation actions).
4. **Read-Only Paged Query (`RO Query`)** simulating `vpp gui` / `vpp mcp` inspection latency.
5. **Two-Phase Decision Defense Dossier Rendering** (`dossier.md` + `dossier.html`).
6. **Wave 2 Post-Patch Diff & Handoff Verification** (`DiffEngine` confirming `VERIFIED_CLOSED`).

```bash
python benchmarks/bench_scale.py --lifecycle --findings 250000 --findings 500000 --findings 1000000 --profile bod-26-04
```

| Scale (Raw) | Unique Findings | Assets (Shadow) | Wave 1 (s) | Checkpoint | Handoff (Closed) | RO Query (ms) | Render (s) | Diff Verify | Peak RSS (MiB) | `.vpp.db` (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **250,000** | `201,435` | `1,007` (`149`) | `68.644s` | `0.0007s` (`WAL 0 -> 0 B`) | `6.391s` (`5,209` closed) | `1556.67 ms` | `5.269s` | `14.506s` (`VERIFIED_CLOSED`) | `4,999.19` | `275.01` |
| **500,000** | `342,395` | `1,207` (`178`) | `116.080s` | `0.0011s` (`WAL 0 -> 0 B`) | `10.127s` (`8,333` closed) | `1941.41 ms` | `6.630s` | `23.505s` (`VERIFIED_CLOSED`) | `7,733.68` | `472.26` |
| **1,000,000** | `560,706` | `1,207` (`178`) | `297.258s` | `0.0007s` (`WAL 0 -> 0 B`) | `16.331s` (`8,334` closed) | `2304.77 ms` | `8.104s` | `38.076s` (`VERIFIED_CLOSED`) | `12,280.70` | `723.26` |

> [!TIP]
> Peak RSS stays at **12.0 GiB (`12,280.70 MiB`)** even for a full `1,000,000`-raw-finding multi-wave lifecycle, leaving comfortable headroom on a 32 GB workstation or CI runner. On memory-constrained hosts (`4–8 GB`), set `VPP_DUCKDB_MEMORY_LIMIT` (e.g. `2GB`) and `VPP_DUCKDB_THREADS` to bound DuckDB's buffer pool deterministically.

---

## Layer 4: Isolated 15-Service Multi-Subnet Closed-Loop Fleet

Finally, `v2.2.0` was verified end-to-end against a live **isolated 15-service multi-subnet container fleet** running real vulnerable services, package managers, and network ports across segmented subnets:

1. **Wave 1 Live Scans:** Multi-scanner scans (network, container, web/DAST, SAST, and Nmap discovery) ingested offline into `.vpp.db`.
2. **Handoff Generation:** `vpp export --format agent-pr-bundle` produced a signed `RemediationHandoff@1.0` contract targeting the fleet's active findings.
3. **Real Service Patching:** Target packages and container configurations in the isolated fleet were patched and rebuilt directly.
4. **Wave 2 Re-Scan & Proof:** Fresh Wave 2 scans were ingested into the same `.vpp.db` workspace and checked with `vpp diff --verify-handoff handoff.json --fail-on handoff-unverified`, confirming **`VERIFIED_CLOSED`** with zero remaining targeted findings and zero new `P1` or CISA KEV regressions across all touched services.

---

## Per-Scanner & Per-Source Benchmarks

Real security teams rarely rely on a single scanner. To show exact throughput, extraction completeness, memory delta, and schema validation guarantees for every input path in `v2.2.0`, `benchmarks/bench_per_source.py` benchmarks each individual parser stream, 9-format + cloud OCSF fusion, governance/threat-intel overlays, and all 11 CMDB/cloud inventory compilers on real Linux hardware (`Linux x86_64`, Python `3.12.16`, `12` CPUs, `31 GiB` RAM class, deterministic seed `20260220`).

### 11 Finding Parser Streams (9 Formats + Cloud OCSF Variants)

Each stream runs `5,000` raw findings (`55,000` total across `11` streams) through `SchemaDetector`, streaming `iter_batches()` parsing, asset correlation, and DuckDB ingestion. Every stream achieved **`100%` (`1.0000`) extraction completeness** with zero silent drops and **`<= 13.405 ms` schema detection**, sustaining **`7,687.66–37,983.69` findings/s**:

| Source Stream | Detected Format | Completeness | Detect (ms) | Total (s) | Throughput (findings/s) | Unique | Signal Modes & Reliability |
| --- | --- | :---: | ---: | ---: | ---: | ---: | --- |
| `qualys-csv` | `qualys-csv` | `1.0000` | `2.074` | `0.1316` | `37,983.69` | `3,000` | `credentialed_host` (`1.00`) |
| `nessus-csv` | `nessus-csv` | `1.0000` | `3.443` | `0.1399` | `35,744.77` | `3,000` | `credentialed_host` (`1.00`) |
| `nmap-xml` | `nmap-xml` | `1.0000` | `13.405` | `0.1980` | `25,257.16` | `3,000` | `network_probe` (`0.80`) |
| `sarif-2.1.0` | `sarif-2.1.0` | `1.0000` | `1.984` | `0.2150` | `23,250.89` | `3,600` | `sca_container, static_sast` (`0.55..0.90`) |
| `nessus-xml` | `nessus-xml` | `1.0000` | `2.657` | `0.2230` | `22,417.08` | `3,000` | `credentialed_host` (`1.00`) |
| `nuclei-jsonl` | `nuclei-jsonl` | `1.0000` | `0.839` | `0.2726` | `18,343.46` | `3,000` | `active_dast` (`1.00`) |
| `qualys-xml` | `qualys-xml` | `1.0000` | `11.445` | `0.5197` | `9,620.64` | `3,000` | `credentialed_host` (`1.00`) |
| `ocsf-mixed-jsonl` | `ocsf` | `1.0000` | `0.974` | `0.5745` | `8,703.02` | `2,040` | `cloud_cspm` (`0.85`) |
| `ocsf-mixed-jsonl-gz` | `ocsf` | `1.0000` | `0.978` | `0.5980` | `8,360.59` | `2,040` | `cloud_cspm` (`0.85`) |
| `ocsf-2002-json` | `ocsf` | `1.0000` | `1.165` | `0.6088` | `8,213.45` | `3,000` | `cloud_cspm` (`0.85`) |
| `openvas-xml` | `openvas-xml` | `1.0000` | `12.330` | `0.6504` | `7,687.66` | `3,000` | `credentialed_host` (`1.00`) |

### 9-Format Cross-Scanner + Cloud OCSF Fusion

Ingesting all 9 supported scanner and cloud OCSF formats together into a single `--profile bod-26-04` DuckDB workspace verifies that overlapping detections collapse cleanly without merging distinct NAT or shadow assets:

| Fusion Metric | Measured Result | What It Means |
| --- | ---: | --- |
| Formats Fused Together | `9` | Host, container, web, network, and cloud OCSF telemetry unified in one run |
| Raw -> Unique Canonical Findings | `3,247` -> `367` | Consolidated backlog (`360` cross-scanner fused canonical rows) |
| Duplicate Rows Collapsed | `2,880` (`88.70%`) | Nearly 9 in 10 overlapping detections collapsed without losing provenance |
| False Merges (NAT / Shadow Traps) | `0` (`0.0000`) | Zero distinct hosts behind shared IPs or shadow assets merged mistakenly |
| Cloud Assets Correlated (AWS/GCP/Azure) | `3 / 3` (`1.0000`) | 100% correlation between cloud OCSF resource UIDs and host telemetry |
| Ingest / Full Pipeline Timing | `0.3138s` / `0.3794s` | Sub-second 9-format fusion + full 10-pass scoring/triage/remediation DAG |
| Post-Checkpoint WAL Size | `0 B` | DuckDB WAL flushed cleanly to zero bytes after commit |

### 4 Governance, VEX & Extended Threat-Intel Overlays

| Overlay Source | Workload Tested | Measured Latency | Throughput | Security & Governance Verification |
| --- | --- | ---: | ---: | --- |
| **OpenVEX v0.2.0** (`openvex-0.2.0`) | `500` statements | `12.687 ms` | `39,411.40` stmts/s | `VEX_CONFLICT_OVERRIDE` blocks unsafe `not_affected` claims against live evidence |
| **CycloneDX VEX 1.5** (`cyclonedx-vex-1.5`) | `500` statements | `12.508 ms` | `39,975.17` stmts/s | PURL and BOM reference matching verified offline |
| **GitOps Overlays** (`assets.d/` + `decisions.d/`) | `100` YAML fragments (`200` entries) | `226.794 ms` | `440.93` fragments/s | Fail-closed duplicate-ID conflict detection verified |
| **VulnCheck KEV++ & ENISA EUVD** (`vulncheck-euvd-sqlite`) | `5,000` CVE records | build+sign `42.576 ms`, lookup `109.790 ms` | `45,541.30` lookups/s | HMAC-signed (`hmac_verified: True`) offline SQLite overlay |

### All 11 `vpp assets compile` CMDB & Cloud Compilers

All `11` supported CMDB, EDR, cloud, and discovery compilers were benchmarked on `2,000` records each (`22,000` total records) under `source="auto"` sniffing and Draft 2020-12 `assets.schema.json` validation. Every compiler achieved **`100%` (`11/11`) auto-detection and schema validity** at **`3,841.06–7,899.12` records/s** (`<= 520.690 ms`):

| Inventory Source | Auto-Detected As | Records In -> Rules Out | Compile (ms) | Throughput (records/s) | Schema Valid |
| --- | --- | :---: | ---: | ---: | :---: |
| `nmap-xml` | `nmap-xml` | `2,000` -> `2,000` | `253.193` | `7,899.12` | PASS |
| `csv` | `csv` | `2,000` -> `2,000` | `322.660` | `6,198.47` | PASS |
| `netbox-csv` | `netbox-csv` | `2,000` -> `2,000` | `324.096` | `6,171.00` | PASS |
| `netbox-json` | `netbox-json` | `2,000` -> `2,000` | `403.387` | `4,958.02` | PASS |
| `gcp-compute` | `gcp-compute` | `2,000` -> `2,000` | `423.118` | `4,726.82` | PASS |
| `azure-vm` | `azure-vm` | `2,000` -> `2,000` | `426.830` | `4,685.71` | PASS |
| `qualys-asset-json` | `qualys-asset-json` | `2,000` -> `2,000` | `426.925` | `4,684.66` | PASS |
| `qualys-asset-xml` | `qualys-asset-xml` | `2,000` -> `2,000` | `476.666` | `4,195.81` | PASS |
| `aws-ec2` | `aws-ec2` | `2,000` -> `2,000` | `487.537` | `4,102.25` | PASS |
| `servicenow-json` | `servicenow-json` | `2,000` -> `2,000` | `500.903` | `3,992.79` | PASS |
| `crowdstrike-hosts-json` | `crowdstrike-hosts-json` | `2,000` -> `2,000` | `520.690` | `3,841.06` | PASS |

### Public Sanitized Validation Report Pack & Offline Reproduction

All 6 sanitized public validation reports—verified against `benchmarks/accuracy/accuracy_scorecard.json` using RFC 5737 test-net addresses and RFC 2606 domains—are published under [`examples/v22-accuracy-and-scale-reports/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports):

- [Validation Report Pack Index (`README.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/README.md)
- [Accuracy Validation Report (`accuracy_validation_report.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/accuracy_validation_report.md)
- [Per-Source Parser, Fusion, Overlay & CMDB Benchmark Report (`per_source_benchmark_report.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/per_source_benchmark_report.md)
- [Operational Closed-Loop Simulation Report (`operational_closed_loop_simulation_report.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/operational_closed_loop_simulation_report.md)
- [32 GB Full-Lifecycle Scaling Benchmark Report (`lifecycle_scaling_benchmark_report.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/lifecycle_scaling_benchmark_report.md)
- [Structured Benchmark Summary JSON (`sanitized_v22_benchmark_summary.json`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/sanitized_v22_benchmark_summary.json)

Reproduce the per-source benchmarks and verify the sanitized public report pack locally offline:

```bash
python benchmarks/bench_per_source.py
python scripts/generate_v22_validation_reports.py --verify-only
```

---

## Related Documentation

- [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md)
- [Operational Lab Validation (6-Scanner Case Study)](Operational_Validation_Case_Study.md)
- [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)
- [Benchmarks (Historical `v2.0` & `v1.x` Baselines)](Benchmarks.md)
- [ADR-0005: Remediation Handoff & Zero-Server GitOps Seam](adr/ADR-0005-remediation-handoff-and-gitops.md)
