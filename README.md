<!-- markdownlint-disable MD009 MD026 MD032 MD033 MD041 MD045 -->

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

> ⭐ **If you find VulnParse-Pin (`vpp`) useful, consider starring it on [GitHub](https://github.com/QT-Ashley/VulnParse-Pin) or [sponsoring development on GitHub Sponsors](https://github.com/sponsors/QT-Ashley).** Starting with `v2.0.0`, VulnParse-Pin is licensed under **Apache-2.0** with zero copyleft Python runtime dependencies (`v1.0.0–v1.2.2` remain `AGPL-3.0-or-later`).

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-decision-dossier.png" alt="VulnParse-Pin v2.2.0 Decision Defense Dossier (dossier.html)" width="920">
</p>

## What is VulnParse-Pin?

**VulnParse-Pin (`vpp`)** is an offline-first vulnerability triage and decision-support CLI that consolidates scan results from infrastructure, container, web, and code scanners into a single, explainable remediation plan. It runs locally with zero telemetry, zero SaaS lock-in, and no outbound network traffic required in air-gapped environments.

DevSecOps and AppSec engineers use `vpp` to collapse cross-scanner alert floods into ranked patch actions and CI policy gates; MSPs, vCISOs, and pentesters use it to run live what-if patch simulations and deliver self-contained client roadmaps; federal and GRC teams use it for CISA BOD 26-04 triage and cryptographically verified audit trails; and AI/IDE teams expose it read-only over MCP as a policy-and-proof guardrail.

1. **Ingest & Deduplicate:** Streams reports from Nessus, OpenVAS, Qualys, Trivy/Grype/Semgrep/CodeQL SARIF, Nuclei, OCSF Cloud (`2002`/`2003`, `.json.gz`), and Nmap into one local 16-table DuckDB workspace (`.vpp.db`), merging duplicate detections while preserving every scanner's raw evidence.
2. **Enrich, Govern VEX & Score Offline:** Layers CISA KEV, FIRST EPSS v5 (with 90-day velocity and Pre-KEV early warnings), NVD/GHSA/OSV CVSS provenance, Exploit-DB, VulnCheck KEV++ & ENISA EUVD overlays, OpenVEX/CycloneDX VEX (`--vex`), asset exposure (`assets.yaml` / `assets.d/` + `--nmap`), and scanner reliability into transparent risk scores.
3. **Prioritize, Simulate & Hand Off Patches:** Applies operational or CISA BOD 26-04 SSVC triage rules, checks GitOps waiver assumptions (`decisions.yaml` / `decisions.d/`), simulates patches offline (`vpp simulate`), and exports signed `RemediationHandoff@1.0` contracts (`agent-pr-bundle`).
4. **Verify Closure & Prove Audit Trails:** Proves post-patch remediation cleanly via `vpp diff --verify-handoff` (`VERIFIED_CLOSED`), exports zero-CDN HTML/Markdown Decision Defense Dossiers and Executive Roadmaps, and verifies SHA-256 hash-chained `RunManifest` files strictly read-only (`vpp verify`).

## Try It Offline in 60 Seconds

```bash
# Built-in local browser GUI (works with core install — zero Node, Electron, or extra deps)
pipx install vulnparse-pin && vpp demo --gui

# Or launch the interactive Textual terminal workbench (TUI)
pipx install "vulnparse-pin[ui]" && vpp demo
```

*(Headless / CI mode without launching a UI: `pipx install vulnparse-pin && vpp demo --no-ui`.)*

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif" alt="VulnParse-Pin v2.2.0 offline MCP agent, closed-loop handoff, and browser GUI workbench demo" width="900">
</p>

`vpp demo` runs **100% offline** against a bundled multi-scanner sample pack (Nessus, Trivy, Nuclei, Semgrep, Nmap, asset rules, deferral waivers, and miniature threat-intel snapshots) and powers the full `v2.2.0` workflow shown above:

- **Multi-Scanner Triage (`BOD 26-04`):** Deduplicates overlapping findings into `.vpp-demo.db`, scores CVE threats and non-CVE exposures (`default` or `--profile bod-26-04`), flags unmatched Shadow IT hosts, and catches invalidated waivers (`CVE-2024-3094: kev_flipped, epss_exceeded`).
- **Governed MCP Agent & Closed-Loop Proof:** A scoped `vpp mcp --allow-write --mcp-scopes read,handoff --workspace-root .` session simulates a `clear-kev` plan (`risk 60.19 -> 5.68` across `2` actions), generates a prompt-sanitized `Agent-PR` bundle (`PR_BRIEF.md`, `CHECKLIST.md`, `handoff.json`, `SHA256SUMS`), blocks out-of-scope deferral writes (`DENIED`), verifies post-patch closure (`vpp diff --verify-handoff` -> `[VERIFIED_CLOSED]`), and verifies the SHA-256 `runmanifest.json` (`vpp verify`).
- **Interactive Local Browser GUI (`vpp gui`):** Launches the zero-dependency 7-tab browser workbench (`http://127.0.0.1:8787/`) to inspect Overview KPIs, simulate `Clear KEVs` + preview signed `RemediationHandoff@1.0` packages, drill into live `score_trace` and `ACI@3.0` ML attributions, export read-only Shadow IT `assets.d/` GitOps YAML fragments, and review scan-over-scan Diff & Drift.

*(Demo capture: [`vpp-demo.gif`](https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif) • VHS script: [`vpp-demo.tape`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/demo/vpp-demo.tape).)*

## Why Teams Use VulnParse-Pin

| Traditional Scanners & Spreadsheets | VulnParse-Pin v2.2.0 (`vpp`) |
| --- | --- |
| Flat CVSS sorting and alert overload | Real-world risk scoring combining CISA KEV, EPSS v5 + velocity, verified exploits, VulnCheck/EUVD overlays, exposure, and scanner reliability (**46.03% fewer alerts** at 80% recall in strict temporal backtests) |
| Hundreds of per-CVE tickets | Compresses findings into ranked patch actions with `vpp simulate` what-if testing and signed `RemediationHandoff@1.0` PR bundles verified post-patch (`VERIFIED_CLOSED`) |
| Black-box risk numbers & unverified VEX claims | Auditable score traces, clear CVSS provenance (`NVD > CNA > GHSA > OSV > Scanner`), fail-closed OpenVEX/CycloneDX VEX governance (`VEX_CONFLICT_OVERRIDE`), and SHA-256 `RunManifest` proof |
| Duplicate alerts across tools & cloud feeds | Cross-scanner + OCSF (`2002`/`2003`) deduplication in `.vpp.db` while retaining every scanner's raw detection evidence (`1.0` dedup F1, `0.0` false merges) |
| Stale risk-acceptance spreadsheets & merge conflicts | Zero-server GitOps `assets.d/` & `decisions.d/` fragments, `vpp diff --fail-on stale-assumption\|pre-kev\|handoff-unverified`, and automated `vpp assets` drift audits |
| Hours building client or audit decks | One-command offline HTML/Markdown Dossiers, Executive Roadmaps, interactive Simulators, and built-in `vpp gui` |

## Proven Accuracy, Per-Scanner & 1M-Scale Validation

Every accuracy claim, per-source throughput number, closed-loop patching proof, and million-finding scaling metric below is backed by offline reproducible harnesses and sanitized public reports in [`examples/v22-accuracy-and-scale-reports/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports):

- **Strict No-Lookahead Temporal Backtest (`cutoff_year=2025`, `534` unseen CVEs, `0` feature leakage):** Trained strictly on `2020–2024` CVEs (`192` CVEs) and scored on unseen `2025–2026` CVEs (`534` CVEs, `0` overlap, `in_kev` excluded from features) — cutting alert volume by **`46.03%`** at 80% exploitation recall (`197` alerts vs. `365` for `CVSS >= 7.0` and `317` for CVSS rank) and **`39.18%`** at 90% recall (`222` alerts vs. `365` for `CVSS >= 7.0` and `510` for CVSS rank), with **`PR-AUC 1.0000`** (`ROC-AUC 1.0000`) vs. `0.6665` (`ROC-AUC 0.6984`) for CVSS and Brier calibration **`0.002663`** (`vpp_composite`) / **`0.002494`** (`vpp_pre_kev`).
- **Multi-Scanner + Cloud OCSF + VEX Accuracy (`100%` Extraction, `0` False Merges):** Across the labeled multi-scanner ground-truth corpus (`--profile bod-26-04`), `vpp` achieved **`1.0` extraction completeness** (`23/23` Wave 1 + `13/13` Wave 2 across 8 formats, `0` silent drops), **`1.0` dedup F1** (`0.0` false merge rate across multi-NIC merges and NAT non-merge traps), **`5/5` CVSS provenance tiers** (`NVD`, `CNA`, `GHSA`, `OSV`, `Scanner-Supplied`), **`7/7` CISA BOD 26-04 SLAs**, `2/2` negation & static-SAST P1-cap guardrails, **`3/3` OCSF (`2002`/`2003`)** fixtures, and **`2/2` VEX (`VEX_CONFLICT_OVERRIDE`)** fixtures.
- **Per-Scanner & Per-Source Throughput (Empirical 32 GB Linux Telemetry):**
  - **All `11` finding streams (9 formats):** **`7,687.66–37,983.69` findings/s** with **`100%` extraction completeness** (`55,000 / 55,000` raw findings across Nessus XML/CSV, OpenVAS XML, Qualys XML/CSV, Nmap XML, SARIF 2.1.0, Nuclei JSONL, and OCSF `.json` / `.jsonl` / `.jsonl.gz`).
  - **9-format cross-scanner + cloud OCSF fusion:** Collapsed **`3,247 -> 367` findings** (`88.70%` duplicate-row compression, `2,880` duplicates collapsed, **`0` false merges**, **`3/3` cloud assets correlated**, **`0 B` WAL**, `0.3794s` full pipeline).
  - **VEX, GitOps & extended intel overlays:** OpenVEX `0.2.0` (`39,411.40` statements/s) and CycloneDX VEX `1.5` (`39,975.17` statements/s) with `VEX_CONFLICT_OVERRIDE` verification, GitOps `assets.d/` + `decisions.d/` overlays (`440.93` fragments/s with fail-closed conflict detection), and HMAC-signed `VulnCheck`/`EUVD` lookups (**`45,541.30`/s**).
  - **All `11` CMDB & cloud inventory compilers:** **`3,841.06–7,899.12` records/s**, **`100%` auto-detected and schema-valid** (`2,000 -> 2,000` rules each across `netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`).
- **Closed-Loop Fleet Remediation Proof (`VERIFIED_CLOSED`):**
  - **15-service, 3-subnet segmented fleet simulation:** Across `13` managed + `2` Shadow IT services (`0%` false merges), `vpp` exported a signed `agent-pr-bundle` (`--goal clear-kev`), failed closed pre-patch (`exit 2`, `UNRESOLVED`), verified real `pom.xml` Log4j patching (`3 -> 0` CISA KEVs), and passed `vpp diff --verify-handoff` (`VERIFIED_CLOSED`, `exit 0`).
  - **6-scanner live showcase (Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, Greenbone/OpenVAS):** Collapsed **`259` raw rows -> `242` Wave 1 / `243` Wave 2 unique findings -> `14` ranked patch actions** across 5 targets (3 managed + 2 Shadow IT) — where **`2` container rebuilds cleared 100% of CISA KEVs** (`4 -> 0`, `55.18%` risk cut), the **Top 3 actions eliminated `95.8%` of operational risk** (`232` findings), and `vpp diff --fail-on stale-assumption` caught **`2` invalidated deferrals** (`exit 2`). See the [Operational Validation Case Study](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md).
- **1,000,000-Finding Full Lifecycle Scale (`32 GB` Host, `Linux 6.12 x86_64`, Python `3.12.16`, `--profile bod-26-04`):** Completed full Wave 1 ingest + `0 B` WAL checkpoint + sealed `RemediationHandoff@1.0` + read-only query + bounded Dossier render + Wave 2 `VERIFIED_CLOSED` verification in **`12.0 GiB` (`12,280.70 MiB`) Peak RSS** and **`723.26 MiB` `.vpp.db`**:

| Raw Findings | Unique Findings | Assets (Shadow) | Wave 1 (s) | Checkpoint | Handoff (Closed) | RO Query | Render | Diff Verify | Peak RSS (MiB) | `.vpp.db` (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 250,000 | 201,435 | 1,007 (149) | 68.644 | 0.0007s (`0 B` WAL) | 6.391s (`5,209`) | 1,556.67 ms | 5.269s | 14.506s (`VERIFIED_CLOSED`) | 4,999.19 | 275.01 |
| 500,000 | 342,395 | 1,207 (178) | 116.080 | 0.0011s (`0 B` WAL) | 10.127s (`8,333`) | 1,941.41 ms | 6.630s | 23.505s (`VERIFIED_CLOSED`) | 7,733.68 | 472.26 |
| 1,000,000 | 560,706 | 1,207 (178) | 297.258 | 0.0007s (`0 B` WAL) | 16.331s (`8,334`) | 2,304.77 ms | 8.104s | 38.076s (`VERIFIED_CLOSED`) | 12,280.70 | 723.26 |

**Sanitized Public Report Packs:** [`examples/v22-accuracy-and-scale-reports/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports) ([`README.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/README.md) • [`accuracy_validation_report.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/accuracy_validation_report.md) • [`per_source_benchmark_report.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/per_source_benchmark_report.md) • [`operational_closed_loop_simulation_report.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/operational_closed_loop_simulation_report.md) • [`lifecycle_scaling_benchmark_report.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/lifecycle_scaling_benchmark_report.md) • [`sanitized_v22_benchmark_summary.json`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/v22-accuracy-and-scale-reports/sanitized_v22_benchmark_summary.json)) • [`examples/validation-reports/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports) • [Accuracy and Validation Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md)

## Core Capabilities

- **Multi-Scanner & OCSF Cloud Streaming Ingestion:** Hardened streaming parsers for Nessus XML/CSV, OpenVAS/GVM XML, Qualys VMDR XML/CSV, Nmap XML, SARIF 2.1.0 (Trivy, Grype, Semgrep, OpenGrep, CodeQL, Snyk, Syft), Nuclei JSONL, and OCSF Cloud (`2002` Vulnerability & `2003` Compliance, including bounded `.json.gz`/`.jsonl.gz` and AWS/GCP/Azure asset correlation) — scaling up to `50 GiB` with `--allow-large`. See [**Input Scan Schemas**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md).
- **Offline Threat Intelligence, Native VEX & Explainable ML:** Hydrates local signed caches for CISA KEV, FIRST EPSS v5 (with 90-day velocity and Pre-KEV breakout alerts), NVD CVSS v2/v3/v4, Exploit-DB, GHSA, OSV, VulnCheck KEV++ (`--vulncheck-kev`), and ENISA EUVD (`--euvd`) alongside `< 2 MB` signed distilled ML models (`vpp ml`, defaulting to non-intrusive `shadow` mode) and fail-closed OpenVEX v0.2.0 / CycloneDX VEX (`--vex`, with `VEX_CONFLICT_OVERRIDE` ledger protection).
- **Closed-Loop `RemediationHandoff@1.0` & What-If Simulation (`vpp export`, `vpp diff`, `vpp simulate`):** Groups active findings into ranked package upgrades, container rebuilds, service fixes, and code locations; exports prompt-sanitized `handoff-json` and `agent-pr-bundle` (`PR_BRIEF.md`, `CHECKLIST.md`, `SHA256SUMS`); and mathematically verifies post-patch closure (`vpp diff --verify-handoff` -> `VERIFIED_CLOSED`).
- **Zero-Server GitOps Overlays (`assets.d/` & `decisions.d/`) & 11 Enterprise CMDB Compilers (`vpp assets`, `vpp defer`):** Merges lexicographic YAML fragments with fail-closed conflict detection and optimistic concurrency (`--expected-sha256` / HTTP `409 Conflict`), exports reviewable PR fragments (`--fragment-dir`), and compiles `assets.yaml` from all 11 supported inventory formats (`netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`, plus `--source auto`).
- **CISA BOD 26-04 Triage & Stale-Waiver CI Gates (`vpp diff`):** Evaluates operational or `--profile bod-26-04` SSVC rules (keeping CISA KEV as the strict statutory boundary), enforces a static-SAST P1-cap guardrail, and fails CI (`exit 2`) whenever new KEVs, Pre-KEV breakouts, invalidated deferral assumptions, or unverified handoffs appear.
- **Zero-Dependency Local GUI (`vpp gui`), Terminal UI (`vpp ui`), & Scoped Agentic MCP (`vpp mcp`):** Inspect findings, build handoffs (**Handoff Builder**), promote Shadow IT (**Shadow-IT Quick-Tag**), or copy PR YAML (**Copy GitOps Fragment YAML**) in a localhost 7-tab browser workbench (read-only by default, zero Node/CDN), optional Textual TUI, or read-only-by-default MCP server (`11` tools: `7` read + `4` write-gated with `--mcp-scopes`; see [`plugins/vpp-mcp/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/plugins/vpp-mcp)).
- **Audit-Ready Offline Reports & Cryptographic Proof (`vpp verify`):** Generates zero-CDN HTML/Markdown Decision Defense Dossiers, Executive Roadmaps, CSV/JSON exports, and SHA-256 hash-chained `RunManifest` artifacts verified strictly read-only.

## Workflows & Ways to Use VulnParse-Pin

| Operational Domain | Primary Capabilities & Commands | Detailed Guides |
| --- | --- | --- |
| **1. Daily Analyst, Solo SecOps, Pentester & MSP Triage** | `vpp demo --gui`, `vpp gui` (7-tab browser workbench: **Handoff Builder**, **Shadow-IT Quick-Tag**, read-only **Copy GitOps Fragment YAML**, What-If Simulator), `vpp ui`, `vpp simulate` QBR exports | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md) |
| **2. Scoped MCP & AI Coding / Remediation Agents** | Read-only-by-default `vpp mcp`, least-privilege `--allow-write --mcp-scopes` (`read,export,handoff,defer,scan`), prompt-sanitized payloads (`_content_trust`), `agent-pr-bundle` handoffs + `vpp diff --verify-handoff`, `--auth-token-env` + `--allowed-host` | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Remediation Handoff & GitOps](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md) |
| **3. CI/CD & DevSecOps Pipelines (VEX & PR Gates)** | Trivy/Semgrep SARIF + Cloud OCSF `.jsonl.gz` + OpenVEX/CycloneDX `--vex` (`VEX_CONFLICT_OVERRIDE` safety net), `--fail-on p1\|p2\|kev\|pre-kev\|stale-assumption\|handoff-unverified`, `--output-pr-comment` | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [GitHub Actions (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml) • [GitHub Actions (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) • [GitLab CI (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml) • [GitLab CI (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml) |
| **4. Multi-User GitOps Teams (`assets.d/` & `decisions.d/`)** | Lexicographic YAML fragments, zero-DB-write `vpp defer --fragment-dir decisions.d/`, GUI read-only **Copy GitOps Fragment YAML**, fail-closed conflict detection, optimistic concurrency (`--expected-sha256` / HTTP `409 Conflict`) | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Remediation Handoff & GitOps](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md) |
| **5. Cloud OCSF (`2002`/`2003`) & 11 CMDB Compilers** | AWS Security Hub, Google SCC & Azure Defender OCSF ingestion, `scripts/pull_cmdb_snapshot.py` (ServiceNow, Qualys, CrowdStrike), `vpp assets compile` across all 11 sources, `vpp assets audit --fail-on shadow`, `vpp assets bootstrap` | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Input Scan Schemas](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md) |
| **6. Federal (`--profile bod-26-04`), Production & Air-Gapped Enclaves** | Connected staging `vpp intel sync` + signed `VulnCheck KEV++` (`--vulncheck-kev`) / `ENISA EUVD` (`--euvd`) caches (with strict statutory CISA-KEV isolation for BOD 26-04 SLAs), `vpp diff --re-enrich`, `VPP_DUCKDB_MEMORY_LIMIT` / `VPP_DUCKDB_THREADS`, signed webhooks (`VP_WEBHOOK_HMAC_KEY`), `vpp verify` | [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md) |

**Starter Commands:**

**1. DevSecOps & CI Closed-Loop Security Gate (Compress Alerts + Verify Patch Handoffs)**

```bash
trivy fs . --scanners vuln,misconfig --format sarif --output trivy.sarif
vpp scan trivy.sarif --assets assets.d/ --decisions decisions.d/ --vex app.openvex.json \
  --profile bod-26-04 --db .vpp.db --run-id wave1 --output-dossier out/dossier
vpp export --db .vpp.db --run-id wave1 --format agent-pr-bundle --goal clear-kev -o out/handoff
# After patching and scanning wave2:
vpp diff --db .vpp.db --base wave1 --target wave2 --verify-handoff out/handoff/handoff.json \
  --fail-on handoff-unverified --output-pr-comment out/pr_comment.md
```

**2. AI / IDE & Scoped MCP Agents (Read-Only Policy Rail + Least-Privilege Handoffs)**

```bash
vpp mcp --db .vpp-demo.db --transport stdio
# Optional scoped write-enabled mode (prompt-sanitized payloads + hash-chained ledger events)
vpp mcp --db .vpp-demo.db --allow-write --mcp-scopes read,handoff --decisions decisions.d/ --workspace-root .
```

**3. MSPs, vCISOs & Pentesters (Compile Inventory, Simulate QBRs, Launch Local GUI)**

```bash
vpp assets compile inventory.json --source auto --merge assets.yaml --output assets.yaml
vpp assets audit --db engagement.vpp.db --assets assets.yaml --fail-on shadow
vpp simulate --db engagement.vpp.db --goal risk-pct --target-risk-pct 80 --output-md out/qbr.md --output-html out/simulator.html
vpp gui --db engagement.vpp.db --assets assets.yaml --decisions decisions.yaml
```

**4. Federal, GRC & Air-Gapped Enclaves (Zero-Egress BOD 26-04 + Read-Only Verification)**

```bash
vpp scan nessus.nessus trivy.sarif nuclei.jsonl --nmap nmap.xml \
  --assets assets.yaml --decisions decisions.yaml --offline --profile bod-26-04 \
  --db enclave.vpp.db --output-dossier out/dossier --output-runmanifest out/runmanifest.json
vpp verify out/runmanifest.json
```

Templates & recipes: [GitHub Actions (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml) • [GitHub Actions (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) • [GitLab CI (Trivy)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml) • [GitLab CI (Closed-Loop GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml) • [`examples/`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md)

## Installation

**Homebrew (macOS & Linux)** — installs precompiled bottles (`arm64_sequoia`, `x86_64_linux`, `arm64_linux`), `[ui]` TUI, man pages, and shell completions:

```bash
brew install qt-ashley/tap-vpp/vulnparse-pin
```

**Debian, Ubuntu & Kali (Signed APT Repo & Universal `.deb`)** — self-contained CPython `3.12.16` + `[ui]`, no system Python needed:

```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkg.vulnparse-pin.com/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/vulnparse-pin.gpg
echo "deb [signed-by=/usr/share/keyrings/vulnparse-pin.gpg] https://pkg.vulnparse-pin.com/apt stable main" | sudo tee /etc/apt/sources.list.d/vulnparse-pin.list > /dev/null
sudo apt-get update && sudo apt-get install -y vulnparse-pin
```

**RHEL, Rocky, AlmaLinux & Fedora (Signed DNF/RPM Repo & Universal `.rpm`):**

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

*(Air-gapped `.deb`/`.rpm` downloads with `SHA256SUMS.asc` GPG signatures and SLSA attestations are attached to [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases).)*

**Python (`pipx` / `pip`), Portable Container (`ghcr.io`), & From Source:**

```bash
# Isolated CLI install with pipx (core includes built-in browser `vpp gui`, `vpp assets`, `vpp simulate`, `vpp mcp`)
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

See [Installation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Installation.md) and [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md) for air-gapped wheelhouses, Docker Compose, Kubernetes `CronJob`, and `systemd` setups.

## Scope & Reachability Boundary

- **Honest Reachability Boundary:** VulnParse-Pin evaluates **network and operational reachability** using confirmed Nmap open ports (`--nmap`), declarative `assets.yaml` / `assets.d/` exposure rules, OpenVEX v0.2.0 and CycloneDX 1.5/1.6 VEX statements (`--vex`, with `VEX_CONFLICT_OVERRIDE` active-evidence protection), attack-capability signals, and scanner reliability weighting. It does **not** perform AST source-code call-graph reachability analysis or eBPF kernel execution tracing.
- **Reproducing Benchmarks Offline:** Run `python3 benchmarks/accuracy/run_accuracy_suite.py --cutoff-year 2025 --strict` for Layer 1 & 2 accuracy gates, `python3 benchmarks/bench_per_source.py` for per-source parser/CMDB telemetry, and `python3 benchmarks/bench_scale.py --lifecycle --findings 250000 --findings 500000 --findings 1000000 --profile bod-26-04` for Layer 3 full-lifecycle scaling (alongside the historical `v2.0` 12-table baseline in [Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Benchmarks.md)). See [**Accuracy and Validation Benchmarks**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md).

## Documentation

| Category | Guides & References |
| --- | --- |
| **Start & Operate** | [Official Docs Portal (vulnparse-pin.com/docs)](https://vulnparse-pin.com/docs) • [Docs Index](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/index.md) • [Overview](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md) • [Getting Started (5 Min)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md) • [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md) • [Usage](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Usage.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Remediation Handoff & GitOps](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md) • [Upgrade & Migration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Upgrade%20and%20Migration.md) |
| **Schemas & Inputs** | [**Input Scan Schemas**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md) • [Detection & Parsing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Detection%20and%20Parsing.md) • [ScanResult & DuckDB Schemas](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ScanResult_Schema.md) • [Output Interpretation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Output%20Interpretation.md) • [RunManifest](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/RunManifest.md) |
| **Validation & Deep Dives** | [**Accuracy & Validation Benchmarks**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md) • [6-Scanner Validation Case Study](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md) • [Architecture](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md) • [Pipeline](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Pipeline%20System.md) • [Scoring Deep Dive](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Scoring%20and%20Prioritization%20Deep%20Dive.md) • [ACI](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ACI%20Feature%20Explanation.md) • [ML Calibration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ML%20Calibration%20and%20Benchmarks.md) • [Security Features](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Security%20Features.md) • [ADR-0003 (MCP)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0003-mcp-agentic-seam.md) • [ADR-0004 (ML)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0004-explainable-offline-ml.md) • [ADR-0005 (Handoff/GitOps)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0005-remediation-handoff-and-gitops.md) • [ADR-0006 (OCSF/VEX)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0006-ocsf-and-vex-governance.md) |
| **Project & Community** | [Roadmap](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/ROADMAP.md) • [Changelog](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md) • [Contributing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CONTRIBUTING.md) • [Code of Conduct](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CODE_OF_CONDUCT.md) • [Security Policy](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md) • [Testing Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Testing%20Guide.md) • [Licensing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md) |

## Support, Sponsoring & Security

- **Sponsor open-source development:** [GitHub Sponsors (`@QT-Ashley`)](https://github.com/sponsors/QT-Ashley) • [Star on GitHub](https://github.com/QT-Ashley/VulnParse-Pin)
- **Enterprise, MSSP & custom support inquiries:** [info@vulnparse-pin.com](mailto:info@vulnparse-pin.com) (general & enterprise) • [support@vulnparse-pin.com](mailto:support@vulnparse-pin.com) (technical support)
- **Vulnerability disclosures:** [GitHub Private Vulnerability Reporting](https://github.com/QT-Ashley/VulnParse-Pin/security/advisories/new) or [security@vulnparse-pin.com](mailto:security@vulnparse-pin.com) (see [`SECURITY.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md))

### Field Testers & Design Partners

Using `vpp` in a real lab, CI pipeline, MSP workflow, or air-gapped environment? I'm looking for a handful of practitioners to stress-test `v2.2` against messy, real-world exports (no sensitive data ever needed—sanitized snippets or schema edge cases only).

**What you get:**
- Priority fixes for parser edge cases or workflow friction you hit.
- Direct input on upcoming inventory compilers (NetBox, CSV, cloud exports) and integrations.
- Optional credit (with a link to your GitHub, blog, or practice) in `ACKNOWLEDGMENTS.md` and `vulnparse-pin.com` — or stay 100% anonymous if you prefer.

Open a [GitHub Discussion](https://github.com/QT-Ashley/VulnParse-Pin/discussions) or reach out via the contact link on [vulnparse-pin.com](https://vulnparse-pin.com) if you'd like to put it through its paces.

## License

Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0** (`Apache-2.0`) — permissive for internal security operations, MSSP/consulting engagements, CI/CD gates, commercial embedding, and hosted services. Historical `v1.0.0–v1.2.2` releases remain under `AGPL-3.0-or-later`. See [`LICENSE`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/LICENSE), [`NOTICE`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/NOTICE), and [Licensing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md).

## Disclaimers

VulnParse-Pin is provided *"as is"*, without warranties or conditions of any kind, as described in Sections 7 and 8 of the Apache License, Version 2.0. VulnParse-Pin assists with vulnerability intelligence and triage prioritization and should be used alongside validation and authorized security operations; users are responsible for verifying external scanner outputs, threat-intelligence feed terms, and remediation actions.
