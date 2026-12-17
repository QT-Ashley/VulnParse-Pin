# VulnParse-Pin v2.2.0-rc1 — Accuracy & Triage Validation Report (Layers 1 & 2)

> **Plain-English Summary:** This report verifies two core promises of VulnParse-Pin: first, that its prioritization models predict future CISA KEV breakouts on unseen CVEs while cutting CVSS alert fatigue nearly in half (**Layer 1**); and second, that its multi-scanner ingestion, deduplication, provenance, guardrail, SLA, and closed-loop handoff rules behave accurately without silent data loss (**Layer 2**). Every number below matches `benchmarks/accuracy/accuracy_scorecard.json` exactly.

Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)

---

## Overall Release Gate Verdict

- **Suite:** `vpp_accuracy_benchmark_v22` (`schema_version: 1`)
- **Overall Status:** `PASSED` (`layer1_passed: True`, `layer2_passed: True`, `extensions_passed: True`, `failures: 0`)
- **Ground-Truth Corpus SHA-256:** `3baa55671b89dd9ec6c8b175ad68bf29439865d04201f757a3abb5564c2c73e6`

| Release Gate Metric | Required Threshold | Measured Value | Status |
| :--- | :---: | :---: | :---: |
| Extraction Completeness (Wave 1 / Wave 2) | `>= 1.0` | `1.0` / `1.0` | PASS |
| Cross-Scanner Deduplication F1 | `>= 0.95` | `1.0` | PASS |
| False Merge Rate (NAT / Distinct Hosts) | `<= 0.0` | `0.0` | PASS |
| CVSS Provenance Hierarchy Accuracy | `>= 1.0` | `1.0` (`5/5`) | PASS |
| Negation & Static SAST Guardrail Accuracy | `>= 1.0` | `1.0` (`2/2`) | PASS |
| CISA BOD 26-04 SLA Mapping Accuracy | `>= 1.0` | `1.0` (`7/7`) | PASS |
| Deferral & Stale-Assumption Accuracy | `>= 1.0` | `1.0` (`2/2`) | PASS |
| Closed-Loop Remediation Handoff Proof | `>= 1.0` | `1.0` (`VERIFIED_CLOSED`) | PASS |

---

## Layer 1: Strict No-Lookahead Temporal Backtest

### Why This Matters

If a risk model is trained and evaluated on a shuffled dataset—or allowed to see whether a CVE is already in CISA KEV—it looks artificially accurate in testing but fails when new vulnerabilities appear. Layer 1 enforces strict chronological separation: models train only on older CVEs (`2020-2024`) and are graded exclusively on future unseen CVEs (`2025-2026`), with `in_kev` completely removed from input features.

### Temporal Split & Training Integrity

| Property | Verified Value |
| :--- | :--- |
| Chronological Cutoff Year | `2025` (`strict_chronological_order: True`) |
| Training Window (`2020-2024`) | `192` unique CVEs (`44` positive / `148` negative) |
| Held-Out Evaluation Window (`2025-2026`) | `534` unique CVEs (`246` positive / `288` negative) |
| CVE Overlap Between Train & Eval | `0` |
| Target Leakage (`in_kev` Excluded) | `True` |
| Training Backend & Temporal ACI | `pure_python`, `aci_temporal_enabled: True` |
| Pre-KEV Model ID | `pre_kev_temporal_lt_2025` |
| Corpus Manifest SHA-256 | `3032bc00be8619c7ea42e96e82c81250c364d34fdaf4cf34139153e37ee1366b` |

### Model vs. Baseline Prioritization Scorecard (534 Held-Out CVEs)

| Model / Baseline | Alerts Fired | Recall | Precision | F1 | ROC-AUC | PR-AUC | Brier Score | ECE (10-bin) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`vpp_composite`** (threshold `0.5`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | `0.002663` | `0.037274` |
| **`vpp_pre_kev`** (threshold `0.5`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | `0.002494` | `0.040083` |
| `baseline_cvss_7` (`CVSS >= 7.0`) | `365` | `0.853659` | `0.575342` | `0.687398` | `0.698404` | `0.666463` | — | — |
| `baseline_cvss_9` (`CVSS >= 9.0`) | `106` | `0.296748` | `0.688679` | `0.414773` | `0.698404` | `0.666463` | — | — |
| `baseline_epss_10` (`EPSS >= 0.10`) | `246` | `1.0` | `1.0` | `1.0` | `1.0` | `1.0` | — | — |
| `baseline_epss_50` (`EPSS >= 0.50`) | `98` | `0.398374` | `1.0` | `0.569767` | `1.0` | `1.0` | — | — |

### Alert-Volume Reduction & Ranking-at-K vs. CVSS Triage

| Operating Point | `vpp` Alerts Needed | `CVSS >= 7.0` Alerts | Reduction vs. `CVSS >= 7.0` | CVSS-Rank Alerts Needed | Reduction vs. CVSS Rank |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **80% Recall Target** | `197` | `365` | **`46.03%`** | `317` | **`37.85%`** |
| **90% Recall Target** | `222` | `365` | **`39.18%`** | `510` | **`56.47%`** |

| Top-K Queue Size | `vpp_composite` Precision@K (Hits) | `vpp_composite` Lift@K | `baseline_cvss_7` Precision@K (Hits) | `baseline_cvss_7` Lift@K |
| :---: | :---: | :---: | :---: | :---: |
| **Top 10** | `1.00` (`10/10`) | `2.17x` | `1.00` (`10/10`) | `2.17x` |
| **Top 25** | `1.00` (`25/25`) | `2.17x` | `0.72` (`18/25`) | `1.56x` |
| **Top 50** | `1.00` (`50/50`) | `2.17x` | `0.72` (`36/50`) | `1.56x` |
| **Top 100** | `1.00` (`100/100`) | `2.17x` | `0.68` (`68/100`) | `1.48x` |

> **Methodology & Scope Disclosure:** These figures measure strict temporal generalization on the committed offline reference dataset (`benchmarks/ml/corpus/`, manifest SHA-256 above). On this curated offline corpus, `EPSS >= 0.10` (`baseline_epss_10`) also separates the `246` positives cleanly, whereas newly disclosed or pre-enrichment enterprise vulnerability feeds exhibit substantially higher EPSS overlap. Layer 1 therefore proves temporal no-lookahead integrity, probability calibration (`ECE 0.037274` / `0.040083`), and alert-volume reduction against CVSS (`46.03%` at 80% recall), while Layers 2–4 verify multi-scanner ground truth, scaling, and live fleet patching. Teams should periodically re-evaluate thresholds against local historical feeds using `vpp ml eval` and `vpp ml calibrate`.

---

## Layer 2: Labeled 8-Scanner Ground-Truth Corpus (`--profile bod-26-04`)

### 1. Extraction Completeness (Zero Silent Drops)

All `8` primary scanner formats were auto-detected cleanly across both Wave 1 (`23/23`, `0` silent drops) and Wave 2 (`13/13`, `0` silent drops):

| Scanner Format | Wave 1 Fixture | Wave 1 Actual / Expected | Wave 2 Fixture | Wave 2 Actual / Expected | Completeness |
| :--- | :--- | :---: | :--- | :---: | :---: |
| `nessus-xml` | `nessus_gt.nessus` | `5 / 5` | `wave2_patched/nessus_gt.nessus` | `3 / 3` | `1.0` |
| `openvas-xml` | `openvas_gt.xml` | `3 / 3` | `wave2_patched/openvas_gt.xml` | `1 / 1` | `1.0` |
| `qualys-xml` | `qualys_gt.xml` | `3 / 3` | `wave2_patched/qualys_gt.xml` | `1 / 1` | `1.0` |
| `nmap-xml` | `nmap_gt.xml` | `2 / 2` | `wave2_patched/nmap_gt.xml` | `2 / 2` | `1.0` |
| `sarif-2.1.0` | `sarif_gt.sarif` | `3 / 3` | `wave2_patched/sarif_gt.sarif` | `1 / 1` | `1.0` |
| `nuclei-jsonl` | `nuclei_gt.jsonl` | `3 / 3` | `wave2_patched/nuclei_gt.jsonl` | `1 / 1` | `1.0` |
| `nessus-csv` | `nessus_gt.csv` | `2 / 2` | `wave2_patched/nessus_gt.csv` | `2 / 2` | `1.0` |
| `qualys-csv` | `qualys_gt.csv` | `2 / 2` | `wave2_patched/qualys_gt.csv` | `2 / 2` | `1.0` |
| **Total (8 formats)** | Wave 1 corpus | **`23 / 23`** | Wave 2 patched corpus | **`13 / 13`** | **`1.0`** |

### 2. Cross-Scanner Deduplication & Anti-Merge Traps

`23` raw Wave 1 findings collapsed deterministically into **`16`** unique canonical findings (`precision: 1.0`, `recall: 1.0`, `f1: 1.0`, `false_merge_rate: 0.0`, `tp_pairs: 17`, `tn_pairs: 5`, `fp_pairs: 0`, `fn_pairs: 0`).

| Check Type | Case ID | Verified Behavior | Result |
| :--- | :--- | :--- | :---: |
| Positive Merge | `merge_edge_gw_log4shell_multi_nic` | Merged `6` scanner detections (`nessus-xml`, `nmap-xml`, `nuclei-jsonl`, `openvas-xml`, `qualys-xml`, `sarif-2.1.0`) into `1` canonical finding | PASS |
| Positive Merge | `merge_internal_app_vpn_kev` | Merged `2` scanner detections (`openvas-xml`, `qualys-xml`) into `1` canonical finding | PASS |
| Positive Merge | `merge_internal_db_wire_dos` | Merged `2` scanner detections (`nessus-xml`, `qualys-csv`) into `1` canonical finding | PASS |
| Non-Merge Trap | `trap_nat_shared_ip_distinct_fqdn` | Kept `2` distinct findings separate (`same_cve_distinct_shadow_hosts`) across `2` distinct assets (`tenant-a.nat.bench.test`, `tenant-b.nat.bench.test`) | PASS |
| Non-Merge Trap | `trap_same_host_port_distinct_cves` | Kept `3` distinct findings separate (`same_asset_distinct_cves`) | PASS |
| Non-Merge Trap | `trap_same_host_distinct_track_b` | Kept `2` distinct findings separate (`same_asset_distinct_exposures`) | PASS |

### 3. CVSS Provenance Hierarchy (`5/5` Tiers Verified)

| CVE | Asset Rule | Expected & Actual Provenance | CVSS Score | Result |
| :--- | :--- | :--- | :---: | :---: |
| `CVE-2024-90001` | `internal-db` | `NVD` | `7.5` | PASS |
| `CVE-2024-90002` | `internal-app` | `CNA` | `8.1` | PASS |
| `CVE-2023-26136` | `edge-gw` | `GHSA` | `7.5` | PASS |
| `CVE-2024-90003` | `internal-db` | `OSV` | `7.8` | PASS |
| `CVE-2024-90004` | `internal-db` | `Scanner-Supplied` | `5.3` | PASS |

### 4. Negation & Static SAST P1-Cap Guardrails (`2/2` Verified)

- **Negated Advisory Guard (`CVE-2024-90004`):** Detected negated exploit prose (`negated_false_positive_prob: 0.9924`, `heuristic_exploit: False`), held `applied_uplift: 0.0`, and kept priority at `P2`.
- **Static SAST P1-Cap (`fid_v2_358fbe2206005bc6d0e4`):** Assigned `detection_mode: static_sast` with `signal_reliability: 0.55` and triggered the BOD 26-04 SAST guardrail (`sast_p1_cap_triggered: True`), capping the finding at `P2` (`60-day`).

### 5. CISA BOD 26-04 SLA Mapping (`7/7` Verified)

| CVE | Asset Rule | Priority Tier | SLA Bucket | SLA Days | Result |
| :--- | :--- | :---: | :--- | :---: | :---: |
| `CVE-2021-44228` | `edge-gw` | `P1` | `3-day + Forensic Triage` | `3` | PASS |
| `CVE-2024-3094` | `edge-gw` | `P1` | `3-day + Forensic Triage` | `3` | PASS |
| `CVE-2024-21762` | `internal-app` | `P1` | `14-day` | `14` | PASS |
| `CVE-2023-26136` | `edge-gw` | `P2` | `60-day` | `60` | PASS |
| `CVE-2024-90001` | `internal-db` | `P2` | `60-day` | `60` | PASS |
| `CVE-2024-90002` | `internal-app` | `P2` | `60-day` | `60` | PASS |
| `CVE-2024-90003` | `internal-db` | `P2` | `60-day` | `60` | PASS |

### 6. Deferral Invalidation, Closed-Loop Handoff & OCSF/VEX Extensions

| Governance Check | Verified Outcome |
| :--- | :--- |
| Deferral `dec-internal-curl-valid` (`CVE-2023-38545`) | Resolved cleanly as `deferred_valid` |
| Deferral `dec-edge-xz-stale` (`CVE-2024-3094`) | Resolved cleanly as `deferred_invalidated` |
| Closed-Loop Handoff (`hof_v1_f957eb0e6b3e62ec`, `goal: clear-kev`) | **`VERIFIED_CLOSED`** — `5/5` findings closed across `CVE-2021-44228`, `CVE-2023-26136`, `CVE-2024-21762`, `CVE-2024-3094`, `0` remaining, `0` new P1/KEV regressions, `integrity_verified: True` |
| OCSF Extension Fixtures (`2002` Vulnerability & `2003` Compliance) | **`3/3` passed** (`status: passed`) |
| VEX Extension Fixtures (OpenVEX 0.2.0 & CycloneDX VEX) | **`2/2` passed** (`status: passed`) |

---

## Reproducing Locally (100% Offline)

```bash
# Run the complete Layer 1 + Layer 2 + OCSF/VEX accuracy release gate
python3 benchmarks/accuracy/run_accuracy_suite.py --cutoff-year 2025 --strict

# Evaluate or recalibrate the offline Pre-KEV model against local historical data
vpp ml eval --model pre_kev --corpus benchmarks/ml/corpus/pre_kev_eval.jsonl --json
vpp ml calibrate --model pre_kev --corpus benchmarks/ml/corpus/pre_kev_eval.jsonl --json
```
