<!-- markdownlint-disable MD009 MD026 MD032 MD033 MD041 MD045 -->
<!-- mcp-name: io.github.QT-Ashley/vulnparse-pin -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp-logo-light.svg">
    <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp_logo_pack_transparent/logo.svg" alt="VulnParse-Pin logo" width="136">
  </picture>
</p>

<h1 align="center">VulnParse‑Pin v2.2.0</h1>

<p align="center"><strong>Turn 100,000 noisy Trivy, OpenVAS, Nuclei, and Nessus alerts into a defensible 20-item patch list—offline, in seconds.</strong></p>

<p align="center">Normalize • Enrich • Prioritize • Defend • Diff</p>

<p align="center">
<a href="https://vulnparse-pin.com">Website</a> •
<a href="https://vulnparse-pin.com/docs">Documentation</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md">Overview</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md">Input Scan Schemas</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Features.md">Features</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md">Architecture</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md">Getting Started</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md">Changelog</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md">Licensing</a> •
<a href="https://github.com/sponsors/QT-Ashley">Sponsor</a>
</p>

![Static Badge](https://img.shields.io/badge/VulnParsePin-vpp-D91E2A?style=plastic&logo=github) ![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg) ![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg) ![Security](https://img.shields.io/badge/security-audited-green.svg) ![Release Version](https://img.shields.io/github/v/tag/QT-Ashley/VulnParse-Pin) ![Last Commit](https://img.shields.io/github/last-commit/QT-Ashley/VulnParse-Pin) ![Stars](https://img.shields.io/github/stars/QT-Ashley/VulnParse-Pin) ![Issues](https://img.shields.io/github/issues/QT-Ashley/VulnParse-Pin) [![PyPI Downloads](https://static.pepy.tech/personalized-badge/vulnparse-pin?period=total&units=INTERNATIONAL_SYSTEM&left_color=BRIGHTGREEN&right_color=BRIGHTGREEN&left_text=PyPi+downloads)](https://pepy.tech/projects/vulnparse-pin) [![CodeQL](https://github.com/QT-Ashley/VulnParse-Pin/actions/workflows/codeql.yml/badge.svg)](https://github.com/QT-Ashley/VulnParse-Pin/actions/workflows/codeql.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/QT-Ashley/VulnParse-Pin/badge)](https://scorecard.dev/viewer/?uri=github.com/QT-Ashley/VulnParse-Pin) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17524/badge)](https://www.bestpractices.dev/projects/17524) [![vpp-mcp MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin/badges/score.svg)](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin)

> ⭐ **If you find VulnParse-Pin useful, consider starring it on [GitHub](https://github.com/QT-Ashley/VulnParse-Pin) or [sponsoring development on GitHub Sponsors](https://github.com/sponsors/QT-Ashley).** Starting with v2.0.0, VulnParse-Pin is licensed under **Apache-2.0** with zero copyleft runtime dependencies (earlier v1.0.0–v1.2.2 releases remain under AGPL-3.0-or-later).

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-decision-dossier.png" alt="VulnParse-Pin v2.2.0 Decision Defense Dossier (dossier.html)" width="920">
</p>

---

## What is VulnParse-Pin?

**VulnParse-Pin (vpp)** is an offline-first vulnerability triage and decision-support tool that combines scan results from infrastructure, container, web, cloud, and code scanners into one clear, defensible patch plan. It runs completely locally with zero telemetry, zero SaaS lock-in, and no outbound internet access required in air-gapped environments.

DevSecOps and AppSec engineers use it to collapse noisy cross-scanner alerts into ranked patch actions and CI policy gates; MSPs, vCISOs, and pentesters use it to run live what-if patch simulations and deliver self-contained client roadmaps; federal and compliance teams use it for CISA BOD 26-04 triage and cryptographically verified audit trails; and AI/IDE teams expose it read-only over MCP as a safe policy guardrail.

1. **Ingest & Deduplicate:** Streams reports from Nessus, OpenVAS, Qualys, Trivy, Grype, Semgrep, CodeQL, Nuclei, cloud OCSF feeds, and Nmap into one local DuckDB workspace, merging duplicate alerts while keeping every scanner's original evidence intact.
2. **Enrich & Score Offline:** Layers CISA KEV, FIRST EPSS (with 90-day trend velocity and early breakout alerts), NVD, GHSA, OSV, Exploit-DB, VulnCheck KEV++, ENISA EUVD, VEX advisories, asset exposure context, and scanner reliability into transparent risk scores.
3. **Prioritize, Triage, Simulate & Hand Off Patches:** Applies operational or CISA BOD 26-04 decision rules, generates offline 3-day forensic evidence collection kits, validates risk waivers, simulates patch impact before making changes, and exports signed engineering handoff bundles.
4. **Verify Closure & Prove Audit Trails:** Confirms post-patch closure automatically on follow-up scans, seals and verifies forensic evidence bundles, exports self-contained HTML and Markdown Decision Defense Dossiers and Executive Roadmaps, and verifies tamper-evident manifests strictly read-only.

---

## Try It Offline in 60 Seconds

```bash
# Built-in local browser GUI (works with core install — zero Node, Electron, or extra deps)
pipx install vulnparse-pin && vpp demo --gui

# Or launch the interactive Textual terminal workbench (TUI)
pipx install "vulnparse-pin[ui]" && vpp demo

# Headless / CI mode without launching a UI
pipx install vulnparse-pin && vpp demo --no-ui
```

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif" alt="VulnParse-Pin v2.2.0 offline MCP agent, closed-loop handoff, and browser GUI workbench demo" width="900">
</p>

The built-in demo runs **100% offline** against a bundled multi-scanner sample pack (Nessus, Trivy, Nuclei, Semgrep, Nmap, asset rules, risk waivers, and miniature threat-intelligence snapshots) to build the demo workspace, and the demo recording above walks through the full v2.2.0 workflow on top of it:

- **Multi-Scanner Triage:** Deduplicates overlapping findings into a local demo workspace, scores both CVE threats and non-CVE exposures under standard or CISA BOD 26-04 rules, highlights unmatched Shadow IT hosts, and flags risk waivers whose assumptions no longer hold.
- **Governed AI Agent & Closed-Loop Proof (shown in the recording):** Runs follow-on commands against the demo workspace in a least-privilege MCP session to simulate clearing all active KEVs in two patch actions, generate a prompt-sanitized pull-request handoff bundle, block out-of-scope deferral writes automatically, confirm closure after patching, and verify the tamper-evident run manifest offline.
- **Interactive Local Browser Workbench:** Opens a zero-dependency 8-tab local browser interface to inspect risk KPIs, run what-if patch simulations, preview signed handoff bundles, inspect score traces and explainable ML attributions, export Shadow IT GitOps asset rules, review scan-over-scan drift, and build, pack, and verify CISA BOD 26-04 forensic triage kits with copyable CLI commands.

*(Demo capture: [Demo GIF](https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif) • Recording script: [VHS Script](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/demo/vpp-demo.tape).)*

---

## Why Teams Use VulnParse-Pin

| Traditional Scanners & Spreadsheets | VulnParse-Pin v2.2.0 |
| --- | --- |
| Flat CVSS sorting and alert overload | Real-world risk scoring combining CISA KEV, FIRST EPSS trends, verified exploits, VulnCheck and EUVD overlays, asset exposure, and scanner reliability (**46.03% fewer alerts** at 80% exploit recall in strict temporal backtests) |
| Hundreds of repetitive per-CVE tickets | Compresses findings into ranked patch actions with offline what-if simulation and signed engineering handoff bundles verified closed after patching |
| Black-box risk scores and unverified VEX claims | Transparent score breakdowns, clear CVSS source precedence, fail-closed VEX governance that never hides active exploitation, and tamper-evident run manifests |
| Duplicate alerts across tools and cloud feeds | Cross-scanner and cloud OCSF deduplication in one local database while keeping every scanner's original evidence intact (100% dedup accuracy, zero false merges) |
| Stale risk-acceptance spreadsheets and merge conflicts | Zero-server GitOps YAML fragments for asset rules and waivers, automated CI failure gates on broken assumptions or new KEVs, and Shadow IT drift audits |
| Hours building client or audit decks | One-command offline HTML and Markdown Decision Defense Dossiers, Executive Roadmaps, interactive Simulators, and built-in local browser GUI |

---

## Proven Accuracy, Per-Scanner & 1M-Scale Validation

Every claim below is backed by offline reproducible benchmarks and public validation reports:

- **Alert Volume Reduction on Unseen CVEs:** Trained on 2020–2024 data and tested on 534 unseen 2025–2026 CVEs with zero data leakage, VulnParse-Pin cuts alert volume by **46.03%** at 80% exploit recall vs. CVSS >= 7.0 (197 vs. 365 alerts, and vs. 317 by CVSS rank) and by **39.18%** at 90% exploit recall (222 vs. 365 for CVSS >= 7.0 and 510 by CVSS rank).
- **100% Extraction & Zero False Merges:** Across our multi-scanner ground-truth test suite, VulnParse-Pin extracted **100%** of findings with zero silent drops and achieved **100% deduplication accuracy with zero false merges** across multi-NIC hosts, shared NAT gateways, cloud OCSF feeds, VEX active-exploit overrides, and CISA BOD 26-04 SLA tiers.
- **High-Speed Multi-Scanner & CMDB Fusion:** Streams all 11 supported scanner and cloud feeds at **7,688–37,984 findings/sec** (collapsing 3,247 overlapping multi-scanner rows into 367 unique findings—an **88.70% duplicate reduction** in 0.38s) and compiles all 11 CMDB and cloud inventory formats at **3,841–7,899 records/sec**.
- **Proven End-to-End Patch Verification:** Across a 15-service segmented fleet (including 2 unmanaged Shadow IT hosts), VulnParse-Pin blocked unpatched runs automatically and confirmed 100% CISA KEV closure (3 to 0) after real Log4j patching. In a live 6-scanner lab (Trivy, Grype, OpenGrep, Nuclei, Nmap, and OpenVAS), it compressed 259 raw alerts into 14 ranked actions—where **2 container rebuilds cleared 100% of CISA KEVs** (55.18% risk cut), the **top 3 actions eliminated 95.8% of operational risk**, and drift checks caught 2 invalidated waivers ([Operational Validation Case Study](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md)).
- **1,000,000-Finding Scale on One 32 GB Linux Machine:** Runs full end-to-end ingestion, deduplication, scoring, patch handoff, queries, report export, and post-patch verification within **12.0 GiB peak memory** and a **723 MiB database**:

| Raw Findings | Unique Findings | Assets (Shadow IT) | Ingest & Score | Patch Handoff | UI Query | Report Export | Patch Verify | Peak Memory | DB Size |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 250,000 | 201,435 | 1,007 (149) | 68.6s | 6.4s | 1.56s | 5.3s | 14.5s | 4.9 GiB | 275 MiB |
| 500,000 | 342,395 | 1,207 (178) | 116.1s | 10.1s | 1.94s | 6.6s | 23.5s | 7.6 GiB | 472 MiB |
| 1,000,000 | 560,706 | 1,207 (178) | 297.3s | 16.3s | 2.30s | 8.1s | 38.1s | 12.0 GiB | 723 MiB |

Full methodology and sanitized report packs: [v2.2 Validation Reports](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports) • [6-Scanner Showcase Reports](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports) • [Accuracy and Validation Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md)

---

## Core Capabilities

- **Multi-Scanner & Cloud Finding Ingestion:** Streams reports from Nessus, OpenVAS, Qualys, Nmap, Nuclei, SARIF tools (Trivy, Grype, Semgrep, OpenGrep, CodeQL, Snyk, and Syft), and cloud OCSF security feeds from AWS, Google Cloud, and Azure—handling scan files up to 50 GiB. See [**Input Scan Schemas**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md).
- **Offline Threat Intelligence, VEX Governance & Explainable ML:** Hydrates local signed caches for CISA KEV, FIRST EPSS (with 90-day velocity and early Pre-KEV breakout alerts), NVD, Exploit-DB, GHSA, OSV, VulnCheck KEV++, and ENISA EUVD alongside three built-in offline machine-learning models (96.43% triage archetype accuracy) and VEX advisory filtering that never overrides confirmed active exploitation.
- **Automated CISA BOD 26-04 3-Day Forensic Triage:** Captures volatile and host evidence **before** patching wipes artifacts using seven built-in CISA 6-step playbooks (Windows IIS/Exchange, Linux services and containers, FortiOS, PAN-OS, Ivanti Connect Secure, plus Windows and Linux baselines), safe read-only PowerShell and POSIX collection scripts, manual DFIR checklists for edge appliances, offline compromise checks, tamper-evident signed evidence bundles, verified 3-day waiver gating, and 6/6 passing offline drill scenarios. See the [**BOD 26-04 Forensic Triage Tutorial**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/BOD%2026-04%20Forensic%20Triage%20Tutorial.md).
- **Closed-Loop Patch Handoffs & What-If Simulation:** Groups active findings into ranked package upgrades, container rebuilds, service fixes, and code changes; lets teams simulate risk reduction offline before patching; exports prompt-sanitized engineering and PR handoff bundles; and verifies post-patch closure on the follow-up scan.
- **Zero-Server GitOps Reviews & 11 Inventory Compilers:** Supports conflict-checked YAML fragments for team pull-request reviews of asset rules and risk waivers, and compiles asset inventories automatically from 11 sources (NetBox JSON/CSV, AWS EC2, Google Compute, Azure VM, ServiceNow, Qualys XML/JSON, CrowdStrike, CSV, and Nmap).
- **CISA BOD 26-04 Prioritization & CI Policy Gates:** Applies standard operational or CISA BOD 26-04 decision rules, prevents static-code findings from crowding out active runtime risks, and fails CI pipelines automatically whenever new KEVs, Pre-KEV breakouts, invalidated waivers, unverified patch handoffs, or unverified 3-day forensic triage appear.
- **Built-In Browser GUI, Terminal Workbench & Scoped MCP Server:** Inspect findings, run what-if patch simulations, build handoffs, promote Shadow IT hosts, copy GitOps review fragments, and run 3-day forensic triage workflows from a zero-dependency local 8-tab browser workbench (read-only by default), an optional interactive terminal UI, or a least-privilege MCP server for AI assistants (13 tools across 6 permission scopes; see the [MCP Plugin](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/plugins/vpp-mcp)).
- **Audit-Ready Offline Reports & Tamper-Evident Proof:** Exports self-contained HTML and Markdown Decision Defense Dossiers, Executive Roadmaps, CSV and JSON exports, and cryptographically chained run and forensic manifests that auditors can verify offline in read-only mode.

---

## Workflows & Ways to Use VulnParse-Pin

| Operational Domain | Primary Capabilities & Workflows | Detailed Guides |
| --- | --- | --- |
| **1. Daily Analyst, Solo SecOps, Pentester & MSP Triage** | Offline 60-second demo, zero-dependency 8-tab browser workbench (patch simulator, handoff builder, Shadow IT tagging, GitOps YAML copy, and forensic triage), terminal UI, and quarterly executive briefing exports | [Solo SysAdmin Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20Solo%20SysAdmin%20and%20Power%20Users.md) • [MSP & Pentester Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20MSP%20and%20Pentester.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md) |
| **2. Scoped MCP & AI Coding / Remediation Agents** | Read-only-by-default MCP server, opt-in least-privilege permission scopes, prompt-sanitized finding data, pull-request handoff bundles verified post-patch, and token/host protection for remote binds | [DevSecOps, CI & SRE Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md) • [Remediation Handoff & GitOps](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md) |
| **3. CI/CD & DevSecOps Pipelines (VEX & PR Gates)** | Container, code, and cloud OCSF scan ingestion with OpenVEX/CycloneDX safety overrides, automated pull-request summaries, and CI fail gates for priority findings, KEVs, stale waivers, and unverified handoffs | [DevSecOps, CI & SRE Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md) • [GitHub Actions (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml) • [GitHub Actions (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) • [GitLab CI (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml) • [GitLab CI (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml) |
| **4. Multi-User GitOps Teams** | Per-rule YAML fragments for assets and waivers, conflict-free pull-request reviews without touching the database, copyable fragments from the browser GUI, and optimistic write protection | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Remediation Handoff & GitOps](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md) |
| **5. Cloud OCSF & 11 CMDB Compilers** | AWS Security Hub, Google SCC, and Azure Defender OCSF ingestion, automated CMDB snapshot pulls (ServiceNow, Qualys, CrowdStrike), auto-detected asset compiling across 11 formats, and Shadow IT drift audits | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Input Scan Schemas](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md) |
| **6. Federal (BOD 26-04), Production & Air-Gapped Enclaves** | Offline threat-intel cache staging with strict CISA KEV SLA boundaries, pre-patch 3-day forensic triage kits and signed evidence bundles, scheduled offline drift re-enrichment, and read-only manifest verification | [FCEB Operators Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20FCEB%20Operators.md) • [BOD 26-04 Forensic Triage Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/BOD%2026-04%20Forensic%20Triage%20Tutorial.md) • [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md) |

### 5-Minute Quickstart Profiles

Pick the role closest to your environment—each snippet gets you running in 5 minutes and links to a full step-by-step guide:

**1. Solo SysAdmin / Power Users** — *One-workstation multi-scanner fusion, shortest patch list, local browser GUI & guarded waivers* ([Full 5-Min Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20Solo%20SysAdmin%20and%20Power%20Users.md))

```bash
vpp scan homelab.nessus containers.trivy.sarif --nmap lan_nmap.xml \
  --db .vpp.db --run-id week1 --output-dossier out/dossier --output-runmanifest out/runmanifest.json
vpp assets bootstrap --db .vpp.db --all-assets --output assets.yaml
vpp simulate --db .vpp.db --goal clear-kev --output-md out/patch_plan.md
vpp gui --db .vpp.db --assets assets.yaml
```

**2. MSP / Pentester** — *Per-client workspace isolation, Shadow IT audit, offline executive deliverables & retest verification* ([Full 5-Min Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20MSP%20and%20Pentester.md))

```bash
vpp assets compile client_inventory.json --source auto --output assets.yaml
vpp scan external.nessus webapp.nuclei.jsonl containers.trivy.sarif --nmap external_nmap.xml \
  --assets assets.yaml --db client_acme.vpp.db --run-id initial --output-runmanifest out/runmanifest.json
vpp assets audit --db client_acme.vpp.db --assets assets.yaml --fail-on shadow --output-md out/shadow_it_audit.md
vpp simulate --db client_acme.vpp.db --goal risk-pct --target-risk-pct 80 --output-html out/remediation_simulator.html
vpp export --db client_acme.vpp.db --format roadmap-html --output out/executive_roadmap.html
```

**3. DevSecOps / CI / SRE** — *GitOps asset and waiver folders, VEX governance, prompt-sanitized PR handoffs, scoped MCP & CI gates* ([Full 5-Min Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md))

```bash
vpp scan trivy.sarif semgrep.sarif cloud_findings.ocsf.jsonl.gz \
  --assets assets.d/ --decisions decisions.d/ --vex app.openvex.json \
  --db .vpp.db --run-id main-baseline --output-dossier out/dossier
vpp export --db .vpp.db --run-id main-baseline --format agent-pr-bundle --goal clear-kev --output out/handoff
# After scanning the fix PR into --run-id pr-head, verify closure in CI (exit 2 if unresolved) or connect an IDE agent over MCP:
vpp scan trivy_pr.sarif semgrep_pr.sarif --assets assets.d/ --decisions decisions.d/ --vex app.openvex.json \
  --db .vpp.db --run-id pr-head
vpp diff --db .vpp.db --base main-baseline --target pr-head --decisions decisions.d/ \
  --verify-handoff out/handoff/handoff.json --fail-on handoff-unverified --output-pr-comment out/pr_comment.md
vpp mcp --db .vpp.db --transport stdio
```

**4. FCEB Operators (BOD 26-04)** — *Air-gapped BOD 26-04 triage, pre-patch 3-day forensic collection kits, signed evidence bundles & waiver gates* ([Full 5-Min Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20FCEB%20Operators.md))

```bash
vpp scan nessus.nessus trivy.sarif nuclei.jsonl --nmap dmz_nmap.xml \
  --assets assets.yaml --offline --profile bod-26-04 \
  --db enclave.vpp.db --run-id fy27-w01 --output-dossier out/dossier --output-runmanifest out/runmanifest.json
vpp triage plan --db enclave.vpp.db --run-id fy27-w01 --output-dir out/triage-kit
# Collect pre-patch artifacts on target host / edge appliance, then HMAC-seal and verify:
export VP_TRIAGE_HMAC_KEY="$(openssl rand -hex 32)"
vpp triage pack --plan out/triage-kit/triage_plan.json --artifacts-dir collected_artifacts/ \
  --output-dir out/evidence --archive out/evidence.tar.gz --triage-hmac-env VP_TRIAGE_HMAC_KEY --db enclave.vpp.db
vpp triage verify out/evidence.tar.gz --triage-hmac-env VP_TRIAGE_HMAC_KEY --require-hmac --fail-on suspicious --db enclave.vpp.db
vpp verify out/runmanifest.json
```

Templates & recipes: [GitHub Actions (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml) • [GitHub Actions (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) • [GitLab CI (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml) • [GitLab CI (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml) • [Runnable Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md)

---

## Installation

**Homebrew (macOS & Linux)** — installs precompiled bottles for Apple Silicon and Linux (x86_64 and ARM64) with the terminal UI, man pages, and shell completions:

```bash
brew install qt-ashley/tap-vpp/vulnparse-pin
```

**Debian, Ubuntu & Kali (Signed APT Repository & Universal DEB Package)** — includes a self-contained Python 3.12 runtime and terminal UI, with no system Python required:

```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkg.vulnparse-pin.com/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/vulnparse-pin.gpg
echo "deb [signed-by=/usr/share/keyrings/vulnparse-pin.gpg] https://pkg.vulnparse-pin.com/apt stable main" | sudo tee /etc/apt/sources.list.d/vulnparse-pin.list > /dev/null
sudo apt-get update && sudo apt-get install -y vulnparse-pin
```

**RHEL, Rocky, AlmaLinux & Fedora (Signed DNF/RPM Repository & Universal RPM Package):**

```bash
sudo tee /etc/yum.repos.d/vulnparse-pin.repo > /dev/null <<'EOF'
[vulnparse-pin]
name=VulnParse-Pin Repository
baseurl=https://pkg.vulnparse-pin.com/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://pkg.vulnparse-pin.com/gpg.key
EOF
sudo dnf install -y vulnparse-pin
```

*(Air-gapped DEB and RPM packages with GPG-signed checksums and SLSA build attestations are attached to [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases).)*

**Python (pipx or pip), Portable Container, & From Source:**

```bash
# Isolated CLI install with pipx (core includes built-in browser GUI, assets, simulate, and MCP)
pipx install "vulnparse-pin[ui,mcp]"     # or: pipx install vulnparse-pin

# Virtual environment with pip
python -m venv .venv && source .venv/bin/activate && pip install "vulnparse-pin[ui,mcp,ml]"

# Non-root multi-arch OCI container (Linux amd64/arm64, --read-only compatible)
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid -v "$PWD:/work" -v "vpp-cache:/cache" \
  ghcr.io/qt-ashley/vulnparse-pin:2.2.0 demo --no-ui --output-dir /work/vpp_demo_output

# From source (development, test suite & benchmarks)
git clone https://github.com/QT-Ashley/VulnParse-Pin.git && cd VulnParse-Pin && pip install -e ".[dev,ui,mcp,ml]" && pytest -q
```

See [Installation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Installation.md) and [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md) for air-gapped offline installs, Docker Compose, Kubernetes CronJob, and systemd setups.

---

## Scope & Reachability Boundary

- **Honest Reachability Boundary:** VulnParse-Pin evaluates **network and operational reachability** using confirmed Nmap open ports, your asset exposure rules, OpenVEX and CycloneDX VEX statements (with active-exploitation safety overrides), attack-capability signals, and scanner reliability weighting. It does **not** perform source-code call-graph reachability analysis or kernel-level runtime tracing.
- **Reproducing Benchmarks Offline:** Every accuracy backtest, per-scanner throughput test, 6-scenario BOD 26-04 forensic drill, and 1,000,000-finding scaling run can be reproduced offline on your own hardware. Full commands and methodology are documented in [**Accuracy and Validation Benchmarks**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md) and [Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Benchmarks.md).

---

## Documentation

| Category | Guides & References |
| --- | --- |
| **5-Minute Quickstarts** | [Getting Started (5 Min)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md) • [Solo SysAdmin & Power Users](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20Solo%20SysAdmin%20and%20Power%20Users.md) • [MSP & Pentester](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20MSP%20and%20Pentester.md) • [DevSecOps, CI & SRE](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md) • [FCEB Operators](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20FCEB%20Operators.md) |
| **Start & Operate** | [Official Docs Portal (vulnparse-pin.com/docs)](https://vulnparse-pin.com/docs) • [Docs Index](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/index.md) • [Overview](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md) • [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md) • [Usage](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Usage.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Remediation Handoff & GitOps](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md) • [BOD 26-04 Forensic Triage Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/BOD%2026-04%20Forensic%20Triage%20Tutorial.md) • [Upgrade & Migration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Upgrade%20and%20Migration.md) |
| **Schemas & Inputs** | [**Input Scan Schemas**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md) • [Detection & Parsing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Detection%20and%20Parsing.md) • [ScanResult & DuckDB Schemas](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ScanResult_Schema.md) • [Output Interpretation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Output%20Interpretation.md) • [RunManifest](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/RunManifest.md) |
| **Validation & Deep Dives** | [**Accuracy & Validation Benchmarks**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md) • [6-Scanner Validation Case Study](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md) • [Architecture](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md) • [Pipeline](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Pipeline%20System.md) • [Scoring Deep Dive](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Scoring%20and%20Prioritization%20Deep%20Dive.md) • [Forensic Triage Deep Dive](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Forensic%20Triage%20Technical%20Deep%20Dive.md) • [ACI](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ACI%20Feature%20Explanation.md) • [ML Calibration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ML%20Calibration%20and%20Benchmarks.md) • [Security Features](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Security%20Features.md) • [ADR-0003 (MCP)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0003-mcp-agentic-seam.md) • [ADR-0004 (ML)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0004-explainable-offline-ml.md) • [ADR-0005 (Handoff/GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0005-remediation-handoff-and-gitops.md) • [ADR-0006 (OCSF/VEX)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0006-ocsf-and-vex-governance.md) |
| **Project & Community** | [Roadmap](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/ROADMAP.md) • [Changelog](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md) • [Contributing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CONTRIBUTING.md) • [Code of Conduct](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CODE_OF_CONDUCT.md) • [Security Policy](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md) • [Testing Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Testing%20Guide.md) • [Licensing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md) |

---

## Support, Sponsoring & Security

- **Sponsor open-source development:** [GitHub Sponsors (@QT-Ashley)](https://github.com/sponsors/QT-Ashley) • [Star on GitHub](https://github.com/QT-Ashley/VulnParse-Pin)
- **Enterprise, MSSP & custom support inquiries:** [info@vulnparse-pin.com](mailto:info@vulnparse-pin.com) (general & enterprise) • [support@vulnparse-pin.com](mailto:support@vulnparse-pin.com) (technical support)
- **Vulnerability disclosures:** [GitHub Private Vulnerability Reporting](https://github.com/QT-Ashley/VulnParse-Pin/security/advisories/new) or [security@vulnparse-pin.com](mailto:security@vulnparse-pin.com) (see the [Security Policy](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md))

### Field Testers & Design Partners

Using VulnParse-Pin in a real lab, CI pipeline, MSP workflow, or air-gapped environment? I'm looking for a handful of practitioners to stress-test v2.2 against messy, real-world exports (no sensitive data ever needed—sanitized snippets or schema edge cases only).

**What you get:**
- Priority fixes for parser edge cases or workflow friction you hit.
- Direct input on upcoming inventory compilers (NetBox, CSV, cloud exports) and integrations.
- Optional credit (with a link to your GitHub, blog, or practice) in Acknowledgments and on vulnparse-pin.com—or stay 100% anonymous if you prefer.

Open a [GitHub Discussion](https://github.com/QT-Ashley/VulnParse-Pin/discussions) or reach out via the contact link on [vulnparse-pin.com](https://vulnparse-pin.com) if you'd like to put it through its paces.

---

## License

Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0**—permissive for internal security operations, MSSP and consulting engagements, CI/CD gates, commercial embedding, and hosted services. Earlier v1.0.0–v1.2.2 releases remain under AGPL-3.0-or-later. See the [License](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/LICENSE), [Notice](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/NOTICE), and [Licensing Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md).

---

## Disclaimers

> [!IMPORTANT]
> **Assistive Decision-Support Only (No Guarantee of Security, Non-Compromise, or Compliance):**
> VulnParse-Pin is an **assistive prioritization, simulation, and forensic triage guide**—never a guarantee that an asset is uncompromised, unexploitable, patched safely, or regulatorily compliant.
>
> - **Independent Validation Required:** Risk scores, prioritization and BOD 26-04 tiers, machine-learning predictions, what-if patch simulations, collection scripts, and forensic triage verdicts (including clean no-IOC results) reflect only the configured rules, scanner inputs, and point-in-time artifacts you provide. Always perform independent human validation, threat hunting, change testing, and authorized incident response.
> - **Sensible Defaults, Highly Configurable:** Out-of-the-box defaults are designed as a practical starting baseline, not universal ground truth. Tailor your asset rules, configuration, scoring and triage policies, risk waivers, machine-learning modes, and custom forensic playbooks to fit your organization's architecture, risk tolerance, and operational priorities.

VulnParse-Pin is provided *"as is"*, without warranties or conditions of any kind, as described in Sections 7 and 8 of the Apache License, Version 2.0. Users are solely responsible for verifying scanner outputs, threat-intelligence feed terms, forensic findings, and remediation actions within authorized environments.
