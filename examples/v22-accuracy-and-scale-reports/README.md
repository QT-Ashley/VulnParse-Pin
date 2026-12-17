# VulnParse-Pin v2.2.0-rc1 — Accuracy, Scale & Operational Validation Reports

Welcome to the **VulnParse-Pin v2.2.0-rc1 Public Validation Report Pack**. These reports explain—in plain English and with exact, reproducible numbers—how `vpp` was verified across temporal forecasting, multi-scanner deduplication, per-source parsing and CMDB compilation, full-lifecycle scaling up to `1,000,000` raw findings, and a live 15-service closed-loop patching exercise.

Every figure in this directory is derived directly from committed offline scorecards, real 32 GB hardware measurements, and sanitized RFC 5737 fleet exercises with zero external network calls.

---

## At-a-Glance Verification Scorecard

| Validation Dimension | What It Proves | Key Verified Result (`v2.2.0-rc1`) | Detailed Report |
| :--- | :--- | :--- | :--- |
| **Layer 1: Temporal Backtest** | Can `vpp` predict future CISA KEV breakouts without lookahead leakage? | **46.03% fewer alerts** at 80% recall (**39.18%** at 90% recall) vs. `CVSS >= 7.0`; ROC-AUC `1.0`, PR-AUC `1.0`, Brier `0.002663` / `0.002494` | [`accuracy_validation_report.md`](accuracy_validation_report.md) |
| **Layer 2: 8-Scanner Ground Truth + OCSF/VEX** | Zero silent drops, zero false NAT merges, and strict BOD 26-04 / VEX / handoff enforcement? | **`23/23`** Wave 1 & **`13/13`** Wave 2 extraction, dedup F1 `1.0` (`0.0` false merges), `7/7` SLAs, `VERIFIED_CLOSED`, `3/3` OCSF & `2/2` VEX | [`accuracy_validation_report.md`](accuracy_validation_report.md) |
| **Per-Source Parsers, Overlays & CMDB** | How fast and cleanly does every supported scanner, overlay, and CMDB compiler run? | **`11` finding streams** (`1.0` completeness), **`9`-format + cloud fusion** (`88.7%` compression, `0` false merges), **`4` VEX/GitOps/intel overlays**, **`11/11` CMDB compilers** auto-detected & schema-valid | [`per_source_benchmark_report.md`](per_source_benchmark_report.md) |
| **Layer 4: Operational Closed-Loop Fleet** | Do real Wave 1 scans, signed handoffs, real code patches, and Wave 2 proofs close cleanly? | **`15` isolated services** across `3` subnets: pre-patch gate exit `2` (`UNRESOLVED`) -> real Log4j patch -> **`VERIFIED_CLOSED`** (exit `0`, KEVs `3 -> 0`); plus 6-scanner showcase (`95.8%` risk cut in Top 3) | [`operational_closed_loop_simulation_report.md`](operational_closed_loop_simulation_report.md) |
| **Layer 3: 32 GB Lifecycle Scaling** | Does a single host handle 250k -> 1M raw findings end-to-end (ingest to diff proof)? | **`1,000,000` raw** (`560,706` unique) full lifecycle in **`12,280.70 MiB`** Peak RSS, **`723.26 MiB`** `.vpp.db`, WAL `0 -> 0 B`, `VERIFIED_CLOSED` | [`lifecycle_scaling_benchmark_report.md`](lifecycle_scaling_benchmark_report.md) |

---

## File Index

| File | Primary Audience | What You Will Find Inside |
| :--- | :--- | :--- |
| [`accuracy_validation_report.md`](accuracy_validation_report.md) | Security Leads, ML Reviewers, Auditors | Plain-English breakdown of Layer 1 no-lookahead temporal backtesting, Layer 2 8-scanner ground-truth extraction/deduplication, CVSS provenance, negation/SAST guardrails, BOD 26-04 SLAs, and OCSF/VEX extension gates. |
| [`per_source_benchmark_report.md`](per_source_benchmark_report.md) | Platform & SecOps Engineers | Hardware-measured per-source throughput, latency, memory delta, and accuracy across all 11 parser streams (9 formats), 9-format + cloud OCSF fusion, 4 VEX/GitOps/VulnCheck-EUVD overlays, and all 11 `vpp assets compile` inventory compilers. |
| [`operational_closed_loop_simulation_report.md`](operational_closed_loop_simulation_report.md) | Engineering Managers, AppSec, CI/CD Owners | Step-by-step walkthrough of the 15-service 3-subnet closed-loop patching workflow (`agent-pr-bundle` -> pre-patch gate block -> real `pom.xml` fix -> `VERIFIED_CLOSED`), fail-closed negative controls, and cross-reference to the 6-scanner validation showcase. |
| [`lifecycle_scaling_benchmark_report.md`](lifecycle_scaling_benchmark_report.md) | Infrastructure Architects & Capacity Planners | Full 6-stage lifecycle timings, WAL compaction behavior, read-only query responsiveness, Peak RSS, and `.vpp.db` footprint across `250,000`, `500,000`, and `1,000,000` raw findings on a single 32 GB Linux host. |
| [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json) | Automation, Auditors & Verification Tests | Strict UTF-8 JSON snapshot containing all verified accuracy, per-source, operational, and scaling metrics (zero `NaN`/`Infinity`, verified parity with `benchmarks/accuracy/accuracy_scorecard.json`). |

Companion repository references:

- Authoritative Layer 1 & Layer 2 scorecard: `benchmarks/accuracy/accuracy_scorecard.json`
- Full documentation guide: `documentation/docs/Accuracy and Validation Benchmarks.md`
- Interactive 6-scanner Wave 1 -> Wave 2 showcase (with zero-CDN HTML simulator & dossiers): `examples/validation-reports/README.md`

---

## Sanitization & Public-Safety Guarantee

Every file in this directory is built and checked fail-closed before it is written:

- **Documentation-Only Addresses & Domains:** All network topologies use strictly **RFC 5737 TEST-NET** ranges (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`) and **RFC 2606** `*.example.invalid` hostnames.
- **Zero Sensitive Leaks:** Automated verification rejects RFC 1918 private networks, loopback addresses, link-local ranges, private lab infrastructure markers, host filesystem paths, inline event handlers, and raw HTML script elements across raw, HTML-unescaped, and URL-decoded layers.
- **Exact Scorecard Parity:** Every accuracy number in `sanitized_v22_benchmark_summary.json` is verified directly against `benchmarks/accuracy/accuracy_scorecard.json` with zero manual transcription.

---

## Reproducing Locally (100% Offline)

```bash
# Regenerate all 6 report files offline (reusing embedded per-source telemetry)
python3 scripts/generate_v22_validation_reports.py

# Re-run live per-source benchmarks locally and regenerate all 6 files
python3 scripts/generate_v22_validation_reports.py --run-per-source

# Run fail-closed sanitization, fence, link, mode, and scorecard parity checks only
python3 scripts/generate_v22_validation_reports.py --verify-only

# Reproduce Layer 1 & Layer 2 accuracy release gates offline
python3 benchmarks/accuracy/run_accuracy_suite.py --cutoff-year 2025 --strict

# Reproduce Layer 3 full-lifecycle scaling benchmarks offline
python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --findings 500000 --findings 1000000 --profile bod-26-04
```
