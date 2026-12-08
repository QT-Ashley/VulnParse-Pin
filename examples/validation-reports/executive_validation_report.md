# VulnParse-Pin v2.1.0 — Executive Validation Report (6-Scanner Offline Lab)

This report translates a real, end-to-end **6-scanner vulnerability management exercise** into plain English for security leaders, engineering managers, MSP clients, and compliance auditors. Every number below comes directly from running **VulnParse-Pin (`vpp`) v2.1.0** offline across two scan waves (`lab-wave-1` -> `lab-wave-2`) under the **CISA BOD 26-04** triage profile.

---

## The 60-Second Executive Takeaway

- **6 Real Scanners Unified Offline:** Ingested live outputs from **Trivy**, **Grype**, **OpenGrep SAST**, **Nuclei**, **Nmap**, and **Greenbone/OpenVAS** across **5 targets** spanning 3 tiers (3 managed assets + 2 unmanaged Shadow IT hosts).
- **Noise Collapsed Automatically:** Compressed **259 raw scanner evidence rows** into **243 deduplicated Wave 2 findings** (`161` CVE threats + `82` live exposures/weaknesses) and grouped them into just **14 ranked remediation actions**.
- **3 Image Rebuilds Eliminate 95.8% of Total Risk:** Applying only the **Top 3** container rebuild actions resolves **232 of 243 findings** and cuts total operational risk by **95.8%** — while just **2 actions** clear **100% of CISA KEV** findings (135 findings, **54.9%** risk reduction).
- **Stale Waivers Caught Before an Audit:** Between Wave 1 and Wave 2, VulnParse-Pin detected **2 invalidated deferrals** (including `CVE-2021-33503`, whose prior risk acceptance broke when it entered CISA KEV and crossed its EPSS limit) and exited `vpp diff --fail-on stale-assumption` with fail-closed CI code **`2`**.
- **Pre-KEV Early Warning & SAST Noise Caps:** Caught **2 Pre-KEV breakout findings** from live EPSS velocity surges, merged **OpenVAS + Nuclei + Nmap** detections on Shadow IT host `198.51.100.99` into a single asset without duplicate rows, and applied the `0.55` SAST signal-reliability guardrail across **3 static findings** (capping **2** at `P2`/`60-day` while letting **1** ML-corroborated exposed command-injection risk surface at `P1`/`14-day`).
- **Cryptographic Audit Proof Offline:** Sealed the Wave 2 run with a hash-chained `RunManifest` digest (`sha256:33282135a7bade45490ebc75be2a2edfb1164ef33d684285284738fae3ab1202`) that passed `vpp verify` cleanly (`PASS`) with zero external network calls.

---

## Before vs. After VulnParse-Pin

| Operational Challenge | Without VulnParse-Pin (Raw Multi-Scanner Spreadsheets) | With VulnParse-Pin v2.1.0 (Verified Wave 2 Results) |
| :--- | :--- | :--- |
| **Cross-Scanner Duplication** | Analysts chase **259 disconnected alerts** across 6 separate scanner formats and schemas. | Deduplicated into **243 unique findings** across 6 scanners, preserving every scanner's provenance. |
| **Remediation Overload** | Patching 243 findings one-by-one looks like months of engineering backlog. | Compressed into **14 minimum-patch actions**; the **Top 3 rebuilds** alone remove **95.8%** of risk (232 findings). |
| **Expired / Broken Risk Waivers** | Static spreadsheet exceptions silently stay "deferred" even after active exploitation starts. | **Falsifiable assumptions** automatically invalidated **2 stale deferrals** when KEV/EPSS changed and failed the CI gate (exit code `2`). |
| **Shadow IT Blind Spots** | Unknown hosts discovered by Nmap, OpenVAS, and Nuclei spawn duplicate rows or get missed entirely. | Automatically merged **OpenVAS + Nuclei + Nmap** telemetry onto Shadow IT hosts `198.51.100.99` and `198.51.100.31` with zero duplicate asset records. |
| **Static SAST Alert Fatigue** | Unverified static code warnings flood P1 queues alongside active internet-facing KEVs. | Signal-reliability (`0.55`) guardrails capped **2 of 3 static SAST alerts** at `P2`/`60-day`, promoting only **1** ML-corroborated exposed RCE path (`14-day`). |
| **Executive & Auditor Proof** | Teams manually stitch screenshots and spreadsheets for QBRs and PCI/BOD audits. | One-command offline **Decision Defense Dossier**, **Executive Roadmap**, **QBR Simulation**, and interactive **Zero-CDN HTML Simulator**, all backed by `vpp verify`. |

---

## Wave 1 -> Wave 2 Empirical Scorecard

| Metric | Wave 1 (`lab-wave-1`, ML `shadow`) | Wave 2 (`lab-wave-2`, ML `active`) | Operational Meaning |
| :--- | :---: | :---: | :--- |
| **Total Assets (Managed / Shadow)** | 5 (3 / 2) | 5 (3 / 2) | All 5 targets tracked cleanly; 2 Shadow IT hosts surfaced without inventory noise. |
| **Deduplicated Findings (Total)** | 242 | 243 | Wave 2 detected 1 new live Nuclei probe (`vpp-lab-wave2-xz`) on `edge-api`. |
| **Track A (CVE Threats) / Track B (Exposures)** | 160 / 82 | 161 / 82 | Dual-track scoring ranks CVE threats and misconfigurations on one scale. |
| **CISA KEV Findings** | 1 | 4 | Persisting `CVE-2021-44228` plus newly added `CVE-2021-33503` (2 assets) and Wave 2 `CVE-2024-3094`. |
| **Pre-KEV Early Warning Findings** | 0 | 2 | EPSS 7-day surge triggered early warning on `CVE-2023-43804` before KEV listing. |
| **Invalidated Deferrals (`deferred_invalidated`)** | 0 | 2 | Prior waiver on `CVE-2021-33503` broke `in_kev=false` and `max_epss=0.05` across 2 assets. |
| **Priority Tiers (`P1` / `P2` / `P3` / `P4`)** | 24 / 12 / 177 / 29 | 27 / 12 / 175 / 29 | Clear separation between urgent 3-day emergencies and routine upgrade backlog. |
| **Minimum-Patch Remediation Actions** | 14 | 14 | 243 Wave 2 findings collapse into 14 actionable engineering tickets. |
| **Diff Gate (`--fail-on stale-assumption`)** | Baseline | Exit code `2` | CI/CD automatically halts release when prior security assumptions expire. |

### What Each of the 6 Scanners Contributed

Each scanner checks a different layer of the stack. VulnParse-Pin ingests all six offline and unifies their evidence into one asset-aware backlog:

| Scanner | Layer Inspected | Plain-English Role in This Validation Lab |
| :--- | :--- | :--- |
| **Trivy** | Container & OS/App Dependencies (`sarif-2.1.0`) | Identifies vulnerable OS libraries and app packages inside `edge-api`, `internal-svc`, and `juice-shop`. |
| **Grype** | SBOM / Package Cross-Check (`sarif-2.1.0`) | Scans the same `edge-api` packages independently so VulnParse-Pin proves deterministic cross-scanner deduplication. |
| **OpenGrep SAST** | Application Source Code (`sarif-2.1.0`) | Flags static source-code flaws (`CWE-78`, `CWE-89`, `CWE-798`) so `vpp` demonstrates its `0.55` SAST confidence guardrail. |
| **Nuclei** | Live HTTP Templates (`nuclei-jsonl`) | Confirms active exposed routes (`vpp-lab-shadow-admin`, Spring Actuator, Wave 2 `CVE-2024-3094` probe) over the network. |
| **Nmap** | Network Port & Service Discovery (`--nmap`) | Supplies live open-port context (`80`, `3000`, `8080`, `8081`, `8888`, `9000`) to confirm exposure and enrich Shadow IT hosts. |
| **Greenbone / OpenVAS** | Full Network Vulnerability Scan (`openvas-xml`) | Probes live HTTP and service exposures across all 5 targets, fusing directly onto Shadow IT host `198.51.100.99` with zero duplicates. |

### Scanner Coverage & Deduplication (Wave 2)

| Scanner Format | Raw Evidence Rows | Distinct Deduplicated Findings |
| :--- | :---: | :---: |
| `sarif-2.1.0` | 238 | 223 |
| `openvas-xml` | 14 | 14 |
| `nuclei-jsonl` | 7 | 7 |

### Target Topology (Sanitized RFC 5737 `198.51.100.0/24`)

| IP / Identifier | Canonical Asset Key | Inventory Status | Exposure Posture | Open Ports | Wave 2 Findings |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `198.51.100.10` | `image=app/edge-api` | Managed (`matched`) | Internet-Facing | 8080, 8081 | 120 |
| `198.51.100.30` | `image=app/juice-shop` | Managed (`matched`) | Internet-Facing | 3000 | 97 |
| `198.51.100.20` | `image=app/internal-svc` | Managed (`matched`) | Internal Only | 9000 | 18 |
| `198.51.100.99` | `host=shadow-rogue.example.invalid\|ip=198.51.100.99` | Shadow IT (`unmatched_shadow`) | Internet-Facing | 8888 | 6 |
| `198.51.100.31` | `host=dvwa.example.invalid\|ip=198.51.100.31` | Shadow IT (`unmatched_shadow`) | Internet-Facing | 80 | 2 |

---

## Minimum-Patch-Set Compression (Top Ranked Actions)

Instead of handing engineering teams **243 individual tickets**, VulnParse-Pin's `Remediation@1.0` pass computes the smallest set of concrete changes that eliminate the most operational risk first:

| Rank | Action Type | Recommended Action | Findings Resolved | KEVs | P1s | Risk Reduced | Cumulative Share | Why This Matters |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| #1 | `rebuild_image` | Rebuild and redeploy image app/edge-api | 117 | 3 | 16 | 610.92 | 48.8% | Rebuilds the container image and patches dozens of OS/application CVEs in one rollout. |
| #2 | `rebuild_image` | Rebuild and redeploy image app/internal-svc | 18 | 1 | 1 | 76.48 | 54.9% | Rebuilds the container image and patches dozens of OS/application CVEs in one rollout. |
| #3 | `rebuild_image` | Rebuild and redeploy image app/juice-shop | 97 | 0 | 8 | 511.85 | 95.8% | Rebuilds the container image and patches dozens of OS/application CVEs in one rollout. |
| #4 | `fix_code_location` | Fix CWE-306 in http://198.51.100.99:8888/admin/console | 1 | 0 | 1 | 10.00 | 96.6% | Locks down an exposed, unauthenticated Shadow IT admin console (CWE-306). |
| #5 | `fix_code_location` | Fix CWE-78 in app/edge-api/vuln_handlers.py | 1 | 0 | 1 | 5.36 | 97.0% | Fixes a high-confidence command-injection code path corroborated by ACI@3.0 ML on an internet-facing asset. |
| #6 | `fix_code_location` | Fix CWE-89 in app/edge-api/vuln_handlers.py | 1 | 0 | 0 | 4.94 | 97.4% | Fixes a static source-code flaw capped at P2 (60-day) by the SAST confidence guardrail. |
| #7 | `fix_code_location` | Fix CWE-798 in app/edge-api/vuln_handlers.py | 1 | 0 | 0 | 4.36 | 97.8% | Fixes a static source-code flaw capped at P2 (60-day) by the SAST confidence guardrail. |
| #8 | `remediate_service` | Remediate tcp/8888: Disable the TRACE and TRACK methods in your web server configuration. Please ... | 1 | 0 | 0 | 6.36 | 98.3% | Hardens a live exposed service port or web server configuration on the target host. |

- **`vpp simulate --goal clear-kev`:** Resolves all **4 KEV findings** (plus **131 co-located CVEs**, **135 total**) in just **2 container rebuilds**, cutting operational risk by **54.9%**.
- **`vpp simulate --top 3`:** Resolves **232 of 243 findings** (**95.5%** of the entire backlog) and reduces total operational risk by **95.8%** in 3 rebuild rollouts.

---

## Highlighted Real-World Triage Decisions Explained Simply

1. **Automatic Stale-Waiver Reversal (`CVE-2021-33503`):** During Wave 1, the team documented a temporary deferral for `urllib3` (`CVE-2021-33503`) with two explicit safety assumptions: `in_kev: false` and `max_epss: 0.05`. In Wave 2, threat intelligence moved `CVE-2021-33503` into CISA KEV and pushed its EPSS score past `0.05`. VulnParse-Pin immediately marked **both** affected assets (`edge-api` and `internal-tier`) as `deferred_invalidated`, re-elevated them for remediation, and caused `vpp diff --fail-on stale-assumption` to return exit code `2`.
2. **Pre-KEV Breakout Early Warning (`CVE-2023-43804`):** Even before formal CISA KEV listing, EPSS velocity jumped by `+0.560` over 7 days (score `0.62`, Pre-KEV score `0.97`). VulnParse-Pin flags this early so teams patch before mass exploitation begins.
3. **SAST Confidence Guardrail (`app/edge-api/vuln_handlers.py`):** Static analyzers routinely fire high-severity warnings without runtime proof. VulnParse-Pin assigns `static_sast` findings a `0.55` signal reliability, capping routine static warnings at `P2` (`60-day`) while allowing ML-corroborated remote execution risks on exposed hosts to surface at `P1` (`14-day`, behind 3-day active KEVs):
   - `app/edge-api/vuln_handlers.py:8` — **Opengrep Finding: sast.rules.vpp-python-hardcoded-secret** (mode=`static_sast`, signal reliability=`0.55`, SAST P1-cap guardrail applied -> capped at `P2` (`60-day`)).
   - `app/edge-api/vuln_handlers.py:13` — **Opengrep Finding: sast.rules.vpp-python-shell-injection** (mode=`static_sast`, signal reliability=`0.55`, corroborated by high-confidence ACI@3.0 ML on an internet-facing asset -> `P1` (`14-day`, behind active 3-day KEVs)).
   - `app/edge-api/vuln_handlers.py:21` — **Opengrep Finding: sast.rules.vpp-python-sqli-fstring** (mode=`static_sast`, signal reliability=`0.55`, SAST P1-cap guardrail applied -> capped at `P2` (`60-day`)).
4. **Shadow-IT Multi-Scanner Fusion (`198.51.100.99`):** An undocumented server (`shadow-rogue.example.invalid`, port `8888`) was observed independently by **Nmap**, **Nuclei** (`vpp-lab-shadow-admin`), and **Greenbone/OpenVAS** (`/phpinfo.php` and HTTP exposure checks). VulnParse-Pin fused all three scanners onto a single `unmatched_shadow` asset record so operators see the complete exposure picture and can promote it into `assets.yaml` with `vpp assets bootstrap` or `vpp gui --allow-write`.

---

## Sanitization & Reproducibility Guarantee

Every artifact in [`examples/validation-reports/`](README.md) is produced directly from the committed offline corpus using a deterministic, fail-closed pipeline:

- **RFC 5737 & RFC 2606 Network/Identity Hygiene:** All RFC 1918 container addresses are mapped 1-to-1 into documentation space (`198.51.100.0/24`), internal domains and owner emails are mapped to `*.example.invalid`, host/container filesystem paths are normalized to logical project paths (`app/edge-api/`, `scans/`, `templates/`), ephemeral container FQDNs and scanner UUIDs are redacted, and embedded HTML snippets/code fences inside untrusted scanner prose are neutralized prior to ingestion.
- **Fail-Closed Verification:** Before a single file is written, `scripts/generate_validation_showcase.py` inspects every output across raw, HTML-unescaped, URL-decoded, and embedded JSON layers to guarantee zero private IPs, zero host paths, zero credentials, zero XSS sinks, and zero external CDN links in the offline HTML deliverables.

Reproduce the entire showcase locally with zero internet access:

```bash
python3 scripts/generate_validation_showcase.py
```

Or explore the same Wave 2 artifacts directly:

- [Interactive Offline Remediation Simulator (`wave2_remediation_simulator.html`)](wave2_remediation_simulator.html)
- [Wave 2 Executive Roadmap — Markdown](wave2_executive_roadmap.md) | [Printable HTML](wave2_executive_roadmap.html)
- [Wave 2 Decision Defense Dossier — Markdown](wave2_decision_dossier.md) | [Printable HTML](wave2_decision_dossier.html)
- [Wave 1 -> Wave 2 Drift & Stale-Waiver Diff](wave1_to_wave2_diff.md)
- [Counterfactual QBR Simulation (`--goal clear-kev` vs `--top 3`)](qbr_simulation_clear_kev.md)
- [Structured Metrics Summary (`sanitized_metrics_summary.json`)](sanitized_metrics_summary.json)
