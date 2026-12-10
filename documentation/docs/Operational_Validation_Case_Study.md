# Operational Lab Validation Case Study (6-Scanner Offline Exercise)

How does **VulnParse-Pin (`vpp`) v2.1.0** hold up when pointed at real, overlapping output from six different security scanners?

This case study walks through an end-to-end, 100% offline **6-scanner validation exercise** across two consecutive scan waves (`lab-wave-1` -> `lab-wave-2`) under the **CISA BOD 26-04** triage profile. Every number, asset record, remediation action, and cryptographic digest below comes directly from the committed, deterministically sanitized validation pack.

---

## 60-Second Executive Takeaway

- **6 Real Scanners Unified Offline:** Ingested live outputs from **Trivy**, **Grype**, **OpenGrep SAST**, **Nuclei**, **Nmap**, and **Greenbone/OpenVAS** across **5 targets** in RFC 5737 documentation space (`198.51.100.0/24`): **3 managed assets** and **2 unmanaged Shadow IT hosts**.
- **Noise Collapsed Automatically:** Compressed **259 raw scanner evidence rows** into **242 Wave 1** and **243 Wave 2 deduplicated findings** (`161` CVE threats + `82` live exposures/weaknesses) and grouped them into just **14 Minimum Patch Set actions** (`Remediation@1.0`).
- **2 Rebuilds Clear 100% of CISA KEVs:** Applying just **2 container image rebuilds** resolves **135 findings**, clears **all 4 CISA KEV exposures (`4 -> 0`)**, clears **both Pre-KEV alerts (`2 -> 0`)**, and cuts total operational risk by **55.2%** (`55.18%`).
- **Top 3 Rebuilds Eliminate 95.8% of Total Operational Risk:** Adding the third ranked container rebuild resolves **232 of 243 findings** (`95.5%` of the entire backlog) and reduces total operational risk from `1241.97` down to `52.16` (**95.8%** reduction).
- **Stale Waivers Caught Before an Audit:** Between Wave 1 and Wave 2, **2 previously deferred findings** on `CVE-2021-33503` violated their safety assumptions (`in_kev: false`, `max_epss: 0.05`) and triggered `vpp diff --fail-on stale-assumption` to halt with exit code **`2`**.
- **Pre-KEV Early Warning & SAST Signal Guardrails:** Surfaced **2 Pre-KEV breakout alerts** on `CVE-2023-43804` before KEV listing, fused **OpenVAS + Nuclei + Nmap** detections onto Shadow IT host `198.51.100.99` with zero duplicate asset rows, and applied the **`0.55` static SAST guardrail** across **3 static findings** (capping **2** at `P2`/`60-day` while allowing **1** ML-corroborated exposed shell-injection path at `P1`/`14-day`).
- **Cryptographic Audit Proof Offline:** Sealed the Wave 2 run with a hash-chained `RunManifest` digest (`sha256:5b647e2e2e4437da972a1e4c578e1449d1426fe1a8d6ddf0e635a8c0b0fed549`) that passed `vpp verify` cleanly (`PASS`) with zero external network calls.

---

## Before vs. After VulnParse-Pin

| Operational Challenge | Without VulnParse-Pin (Raw Multi-Scanner Spreadsheets) | With VulnParse-Pin v2.1.0 (Verified Wave 2 Results) |
| :--- | :--- | :--- |
| **Cross-Scanner Duplication** | Analysts chase **259 disconnected alerts** across 6 separate scanner schemas and severity scales. | Deduplicated into **243 unique Wave 2 findings** across 6 scanners, preserving every scanner's provenance. |
| **Remediation Overload** | Fixing 243 findings one CVE at a time looks like months of fragmented engineering tickets. | Compressed into **14 Minimum Patch Set actions**; the **Top 3 rebuilds** alone eliminate **95.8%** of operational risk (**232 findings**). |
| **Expired / Broken Risk Waivers** | Static spreadsheet exceptions stay "deferred" silently even after active exploitation begins. | **Falsifiable assumptions** automatically invalidated **2 stale deferrals** (`CVE-2021-33503`) and exited CI with fail-closed code **`2`**. |
| **Shadow IT Blind Spots** | Unknown hosts surfaced by Nmap, OpenVAS, and Nuclei create duplicate rows or fall outside CMDB tracking. | Automatically fused **OpenVAS + Nuclei + Nmap** detections onto Shadow IT hosts `198.51.100.99` and `198.51.100.31` with zero duplicate asset records. |
| **Static SAST Alert Fatigue** | Unverified static code warnings compete with active internet-facing KEVs in the P1 queue. | The `0.55` SAST reliability guardrail capped **2 of 3 static findings** at `P2`/`60-day`, promoting only **1** ML-corroborated exposed command-injection path (`P1`/`14-day`). |
| **Executive & Auditor Proof** | Teams stitch screenshots and CSVs manually for QBRs and compliance audits. | One-command offline **Decision Defense Dossier**, **Executive Roadmap**, **QBR Simulation**, and interactive **Zero-CDN HTML Simulator**, verified with `vpp verify`. |

---

## What Each of the 6 Scanners Contributed

Modern environments rely on multiple specialized scanners because no single tool sees container packages, source code, open ports, and live HTTP exposures at the same time. VulnParse-Pin ingests all six offline and unifies their evidence into one prioritized backlog:

| Scanner | Layer Inspected (Format) | Plain-English Role in This Exercise |
| :--- | :--- | :--- |
| **Trivy** | Container & OS/App Dependencies (`sarif-2.1.0`) | Identifies vulnerable OS libraries and application packages across `app/edge-api`, `app/internal-svc`, and `app/juice-shop`. |
| **Grype** | SBOM / Package Cross-Check (`sarif-2.1.0`) | Scans `app/edge-api` packages independently so VulnParse-Pin proves deterministic cross-scanner deduplication. |
| **OpenGrep SAST** | Application Source Code (`sarif-2.1.0`) | Flags static code flaws (`CWE-78`, `CWE-89`, `CWE-798`) in `app/edge-api/vuln_handlers.py` to test the `0.55` SAST confidence guardrail. |
| **Nuclei** | Live HTTP Templates (`nuclei-jsonl`) | Confirms active network-reachable exposures (unauthenticated Shadow IT admin console and Wave 2 `CVE-2024-3094` probe). |
| **Nmap** | Network Port & Service Discovery (`nmap-xml`) | Provides live open-port context (`80`, `3000`, `8080`, `8081`, `8888`, `9000`) to confirm exposure and enrich Shadow IT hosts. |
| **Greenbone / OpenVAS** | Full Network Vulnerability Scan (`openvas-xml`) | Probes live HTTP and service exposures across all 5 targets, fusing directly onto Shadow IT host `198.51.100.99` with zero duplicate asset rows. |

### Wave 2 Scanner Coverage & Deduplication

| Scanner Format | Raw Evidence Rows | Distinct Deduplicated Findings |
| :--- | :---: | :---: |
| `sarif-2.1.0` | 238 | 223 |
| `openvas-xml` | 14 | 14 |
| `nuclei-jsonl` | 7 | 7 |
| **Total Across Scanners** | **259** | **243** *(1 cross-format overlap deduplicated)* |

---

## Wave 1 -> Wave 2 Empirical Scorecard & Sanitized Topology

Between **Wave 1 (`lab-wave-1`, ML `shadow`)** and **Wave 2 (`lab-wave-2`, ML `active`)**, threat intelligence drifted (`CVE-2021-33503` entered CISA KEV and jumped in EPSS, and `CVE-2023-43804` surged in 7-day EPSS velocity) while a new live Wave 2 Nuclei probe triggered on `app/edge-api`.

| Metric | Wave 1 (`lab-wave-1`, ML `shadow`) | Wave 2 (`lab-wave-2`, ML `active`) | What Changed & Why It Matters |
| :--- | :---: | :---: | :--- |
| **Total Assets (Managed / Shadow)** | 5 (3 / 2) | 5 (3 / 2) | All 5 targets tracked cleanly; 2 Shadow IT hosts surfaced loudly without inventory noise. |
| **Deduplicated Findings (Total)** | 242 | 243 | Wave 2 caught 1 newly introduced high-risk finding (`CVE-2024-3094` probe) on `edge-api`. |
| **Track A (CVE Threats) / Track B (Exposures)** | 160 / 82 | 161 / 82 | Dual-track scoring ranks CVE threats and misconfigurations on a single operational scale. |
| **CISA KEV Findings** | 1 | 4 | Persisting `CVE-2021-44228` plus newly escalated `CVE-2021-33503` (2 assets) and `CVE-2024-3094`. |
| **Pre-KEV Early Warning Findings** | 0 | 2 | Active 7-day EPSS velocity surge surfaced 2 new Pre-KEV alerts on `CVE-2023-43804` ahead of KEV listing. |
| **Invalidated Deferrals (`deferred_invalidated`)** | 0 | 2 | Prior `CVE-2021-33503` waiver (`deferred_valid: 2` in Wave 1) broke `in_kev=false` and `max_epss=0.05`. |
| **Priority Tiers (`P1` / `P2` / `P3` / `P4`)** | 24 / 12 / 177 / 29 | 27 / 12 / 175 / 29 | Clear separation between urgent 3-day/14-day priorities and routine upgrade backlog. |
| **BOD 26-04 SLA Buckets** | 4 (`3-day`) / 20 (`14-day`) / 12 (`60-day`) / 206 (`Fix on Upgrade`) | 6 (`3-day`) / 21 (`14-day`) / 12 (`60-day`) / 204 (`Fix on Upgrade`) | Automatically escalates active KEVs into `3-day + Forensic Triage`. |
| **Minimum Patch Set Actions** | 14 | 14 | 243 Wave 2 findings compress into 14 concrete engineering actions. |
| **Diff Gate (`--fail-on stale-assumption`)** | Baseline | Exit code **`2`** | CI/CD blocks promotion automatically when prior risk-acceptance assumptions break. |

### Sanitized Network Topology (`198.51.100.0/24`)

All targets in the published validation pack use **RFC 5737 TEST-NET-2** IP addresses (`198.51.100.0/24`) and **RFC 2606** `*.example.invalid` names:

| IP Address | Canonical Asset Key | Inventory Status | Exposure Posture | Open Ports | Wave 2 Findings |
| :--- | :--- | :--- | :--- | :---: | :---: |
| `198.51.100.10` | `image=app/edge-api` | Managed (`matched`) | Internet-Facing | `8080, 8081` | 120 |
| `198.51.100.30` | `image=app/juice-shop` | Managed (`matched`) | Internet-Facing | `3000` | 97 |
| `198.51.100.20` | `image=app/internal-svc` | Managed (`matched`) | Internal Only | `9000` | 18 |
| `198.51.100.99` | `host=shadow-rogue.example.invalid\|ip=198.51.100.99` | Shadow IT (`unmatched_shadow`) | Internet-Facing | `8888` | 6 |
| `198.51.100.31` | `host=dvwa.example.invalid\|ip=198.51.100.31` | Shadow IT (`unmatched_shadow`) | Internet-Facing | `80` | 2 |

---

## Minimum-Patch-Set Compression & QBR Counterfactual Simulation

Instead of handing engineering teams **243 separate vulnerability tickets**, `Remediation@1.0` solves a weighted set-cover problem to find the **14 smallest concrete actions** that remove the most operational risk first.

| Rank | Action Type | Recommended Action | Findings Resolved | KEVs | P1s | Pre-KEVs | Risk Reduced | Cumulative Share |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **#1** | `rebuild_image` | Rebuild and redeploy image `app/edge-api` (`rem_6669fca5a4b5`) | 117 | 3 | 16 | 1 | 609.01 | **49.0%** |
| **#2** | `rebuild_image` | Rebuild and redeploy image `app/internal-svc` (`rem_93e0e7f60740`) | 18 | 1 | 1 | 1 | 76.31 | **55.2%** |
| **#3** | `rebuild_image` | Rebuild and redeploy image `app/juice-shop` (`rem_8b17be4b4d76`) | 97 | 0 | 8 | 0 | 504.48 | **95.8%** |
| **#4** | `fix_code_location` | Fix `CWE-306` in `http://198.51.100.99:8888/admin/console` (`rem_8aa55a6f73ef`) | 1 | 0 | 1 | 0 | 10.00 | 96.6% |
| **#5** | `fix_code_location` | Fix `CWE-78` in `app/edge-api/vuln_handlers.py` (`rem_eed00286729f`) | 1 | 0 | 1 | 0 | 5.37 | 97.0% |
| **#6** | `fix_code_location` | Fix `CWE-89` in `app/edge-api/vuln_handlers.py` (`rem_a2f918d0c718`) | 1 | 0 | 0 | 0 | 5.06 | 97.4% |
| **#7** | `fix_code_location` | Fix `CWE-798` in `app/edge-api/vuln_handlers.py` (`rem_32fa37ff8bcd`) | 1 | 0 | 0 | 0 | 4.12 | 97.8% |
| **#8** | `remediate_service` | Remediate `tcp/8888`: Disable HTTP `TRACE` and `TRACK` methods (`rem_f204d704a3d1`) | 1 | 0 | 0 | 0 | 6.36 | 98.3% |

*(Actions #9 through #14 address the remaining individual service and OS hardening items on the two Shadow IT hosts, bringing cumulative risk coverage to 100.0%.)*

### QBR Counterfactual Scenarios (`vpp simulate`)

During sprint planning or a Quarterly Business Review (QBR), leaders can compare exact trade-offs before assigning a single ticket:

| Scenario | Command Goal | Actions Selected | Findings Resolved | KEVs Remaining | Pre-KEVs Remaining | P1s Remaining | Operational Risk |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Wave 2 Baseline** | — | 0 | 0 of 243 | 4 | 2 | 27 | `1241.97` (0.0% cut) |
| **Clear All KEVs** | `--goal clear-kev` | **2** (`app/edge-api`, `app/internal-svc`) | **135** (`108` left) | **0** | **0** | 10 | `556.65` (**55.2% cut**) |
| **Top 3 Rebuilds** | `--top 3` | **3** (adds `app/juice-shop`) | **232** (`11` left) | **0** | **0** | **2** | `52.16` (**95.8% cut**) |

---

## Four Real-World Triage Stories Explained Simply

### 1. Stale-Waiver Invalidation (`CVE-2021-33503`)
In Wave 1, the team recorded a temporary deferral (`dec-lab-urllib3-dos-defer`) for `CVE-2021-33503` in `urllib3`, backed by two explicit safety assumptions: `in_kev: false` and `max_epss: 0.05`. By Wave 2, real-world threat intelligence shifted: `CVE-2021-33503` entered the CISA KEV catalog and its EPSS probability jumped from `0.012` to `0.42` (96th percentile). VulnParse-Pin automatically invalidated **both** affected assets (`edge-api.example.invalid` and `internal-svc.example.invalid`), marked them `deferred_invalidated`, escalated their priority from `P3` to `P1`, and exited `vpp diff --fail-on stale-assumption` with CI code **`2`**.

### 2. Pre-KEV Breakout Early Warning (`CVE-2023-43804`)
Most teams only react after a vulnerability hits CISA KEV. For `CVE-2023-43804` (`in_kev: false`), EPSS jumped `+0.560` in 7 days (`+0.605` in 30 days, `epss_slope: 0.138111`), reaching an EPSS score of `0.62` (98.5th percentile) and a `pre_kev_score` of `0.9704`. VulnParse-Pin raised **2 Pre-KEV breakout alerts** (`edge-api` at `P1` and `internal-svc` at `P2`) so engineering teams patch before mass exploitation starts.

### 3. SAST Confidence Guardrail (`app/edge-api/vuln_handlers.py`)
Static code analyzers routinely emit high-severity alerts without proof that a route is reachable at runtime. VulnParse-Pin assigns `static_sast` findings a `0.55` signal reliability and caps uncorroborated static warnings at `P2` (`60-day`), keeping the `P1` queue focused on real emergencies:

- `app/edge-api/vuln_handlers.py:8` — `Opengrep Finding: sast.rules.vpp-python-hardcoded-secret` (`CWE-798`, `static_sast`, reliability `0.55`) -> **Capped at `P2` (`60-day`)**.
- `app/edge-api/vuln_handlers.py:21` — `Opengrep Finding: sast.rules.vpp-python-sqli-fstring` (`CWE-89`, `static_sast`, reliability `0.55`) -> **Capped at `P2` (`60-day`)**.
- `app/edge-api/vuln_handlers.py:13` — `Opengrep Finding: sast.rules.vpp-python-shell-injection` (`CWE-78`, `static_sast`, reliability `0.55`) -> **Corroborated by high-confidence `ACI@3.0` ML on an internet-facing asset**, surfacing at **`P1` (`14-day`)** behind active 3-day KEVs.

### 4. Shadow-IT Multi-Scanner Fusion (`198.51.100.99`)
An undocumented host (`shadow-rogue.example.invalid`, open port `8888`) was observed independently by **Nmap**, **Nuclei** (unauthenticated admin console `http://198.51.100.99:8888/admin/console`), and **Greenbone/OpenVAS** (HTTP service and exposure checks). Instead of creating three separate inventory rows, VulnParse-Pin fused all three scanners onto a single `unmatched_shadow` record (`host=shadow-rogue.example.invalid|ip=198.51.100.99`, **6 findings**). Operators can promote it cleanly into `assets.yaml` using `vpp assets bootstrap` or the built-in browser workbench (`vpp gui --allow-write`).

---

## Browse the Sanitized Validation Pack & Reproduce Offline

All 10 sanitized deliverables live in the public [`examples/validation-reports/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports) directory on GitHub:

- [Validation Pack Overview (`README.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/README.md)
- [Executive Validation Report (`executive_validation_report.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/executive_validation_report.md)
- [Interactive Offline Remediation Simulator (`wave2_remediation_simulator.html`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/wave2_remediation_simulator.html)
- [Wave 2 Executive Roadmap — Markdown (`wave2_executive_roadmap.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/wave2_executive_roadmap.md) | [Printable HTML (`wave2_executive_roadmap.html`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/wave2_executive_roadmap.html)
- [Wave 2 Decision Defense Dossier — Markdown (`wave2_decision_dossier.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/wave2_decision_dossier.md) | [Printable HTML (`wave2_decision_dossier.html`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/wave2_decision_dossier.html)
- [Wave 1 -> Wave 2 Drift & Stale-Waiver Diff (`wave1_to_wave2_diff.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/wave1_to_wave2_diff.md)
- [Counterfactual QBR Simulation (`qbr_simulation_clear_kev.md`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/qbr_simulation_clear_kev.md)
- [Structured Metrics Snapshot (`sanitized_metrics_summary.json`)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/sanitized_metrics_summary.json)

### Reproduce Locally (100% Offline)

Regenerate all 10 sanitized deliverables directly from the repository's committed offline corpus:

```bash
python3 scripts/generate_validation_showcase.py
```

Key `vpp` commands exercised across this workflow:

```bash
# Export the standalone zero-CDN remediation simulator HTML
vpp export --portable --db .vpp.db --run-id lab-wave-2 --format simulator-html --output wave2_remediation_simulator.html

# Simulate clearing all CISA KEV findings for QBR reporting
vpp simulate --portable --db .vpp.db --run-id lab-wave-2 --goal clear-kev --output-md qbr_simulation_clear_kev.md

# Diff Wave 1 -> Wave 2 and fail CI if any deferral assumption expired (exit code 2)
vpp diff --portable lab-wave-1 lab-wave-2 --db .vpp.db --decisions decisions.yaml --fail-on stale-assumption --output-md wave1_to_wave2_diff.md

# Verify the cryptographic RunManifest digest and hash-chained ledger strictly read-only
vpp verify --portable wave2_runmanifest.json

# Open the built-in browser workbench to inspect findings, score traces, and simulations
vpp gui --db .vpp.db --run-id lab-wave-2
```

### Related Documentation

- [How Does It Bring Value](Value_Proof_Analysis.md)
- [Output Interpretation](Output%20Interpretation.md)
- [Workflow Examples](Workflow%20Examples.md)
- [RunManifest Overview](RunManifest.md)
- [Usage Guide](Usage.md)
