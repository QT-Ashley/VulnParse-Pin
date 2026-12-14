# VulnParse-Pin Overview

VulnParse-Pin (`vpp`) is an offline-capable vulnerability intelligence and decision-support engine for teams that need consistent, auditable, and explainable risk prioritization from multi-scanner output.

Starting with **v2.0.0** (`Apache-2.0`) and expanded through **v2.1.x** and **v2.2.0**, it streams reports from infrastructure, container, cloud/OCSF, DAST, and SAST scanners into a persistent **17-table DuckDB workspace (`.vpp.db`)**, enriches matched CVEs and PURLs with threat intelligence (including 90-day EPSS velocity, Pre-KEV breakout alerts, VulnCheck KEV++, and ENISA EUVD), evaluates OpenVEX and CycloneDX VEX statements (`--vex`), scores both CVE and non-CVE exposure findings (`Scoring@3.0` + `ACI@2.0` / `ACI@3.0`), evaluates CISA BOD 26-04 SSVC and deferral policies (`Triage@2.0`), automates BOD 26-04 3-day forensic triage kits and evidence sealing (`vpp triage {plan,pack,verify}`), groups findings into a minimal ranked patch plan (`Remediation@1.0`) for counterfactual what-if simulation (`vpp simulate`) and cryptographically sealed handoff contracts (`RemediationHandoff@1.0`), compiles and audits `assets.yaml` / `assets.d/` inventories (`vpp assets`), detects scan-over-scan policy drift (`vpp diff`), and delivers audit-ready **Decision Defense Dossiers**, **Executive Roadmaps**, standalone **What-If Simulators**, `Agent-PR` bundles, a zero-dependency **local browser GUI (`vpp gui`)**, an optional **Textual TUI (`vpp ui`)**, a read-only-by-default **MCP server (`vpp mcp`)**, and cryptographically verified **`RunManifest` v2** records.

## What it is

- A 14-subcommand CLI (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `simulate`, `assets`, `triage` with nested `plan`, `pack`, `verify`) with a core-install browser workbench (`vpp gui` / `vpp demo --gui`) and optional Textual terminal UI (`vulnparse-pin[ui]`)
- A persistent 17-table DuckDB-backed pipeline: stream/normalize → hydrate snapshots → `NmapAdapter@1.0` → `ACI@2.0` / `ACI@3.0` → `Scoring@3.0` → `Triage@2.0` (with fail-closed VEX governance and DB-backed BOD 26-04 3-day forensic waiver verification) → `TopN@2.0` → `Remediation@1.0` → `Summary@2.0`
- A transparent, dual-track prioritization, forensic triage, and remediation engine supporting CVE threats (EPSS v5 + velocity, Pre-KEV breakout alerts, CISA KEV, VulnCheck KEV++, ENISA EUVD, CVSS v2/v3/v4), non-CVE exposures weighted by Signal Reliability (including `cloud_cspm: 0.85`), 6-step BOD 26-04 3-day forensic triage playbooks (`TriagePlaybook@1.0`, `triage_archetype_v1_core`), counterfactual minimum-patch simulation, and closed-loop `RemediationHandoff@1.0` verification
- A high-volume streaming architecture benchmarked up to `1,000,000` multi-scanner findings (`560,706` unique) with bounded DuckDB memory pragmas, `0 B` post-commit WAL checkpointing, and sub-second UI queries

## What problem it solves

Security, DevSecOps, and MSSP teams often face:

- Siloed scanner formats (Nessus, OpenVAS, Qualys, Trivy/Semgrep SARIF, OCSF cloud security findings, Nuclei, Nmap) with duplicate findings across tools and hundreds of overlapping alerts
- Manual triage bottlenecks, shadow assets missing from CMDBs, and `assets.yaml` rules that drift out of date as cloud and network environments change
- Fragmented enrichment across CISA KEV, FIRST EPSS v5, NVD, Exploit-DB, GHSA, OSV, VulnCheck KEV++, and ENISA EUVD
- Deferrals and VEX claims that silently go stale or conflict with active exploitation evidence when a CVE enters KEV, shows Pre-KEV breakout momentum, spikes in EPSS, or becomes internet-facing
- Opaque risk scores, unverified agent handoffs, and raw per-CVE spreadsheets that fail to show leadership, clients, AI coding agents, or auditors which few patch actions cut the most risk and whether those fixes actually closed the exposure

VulnParse-Pin standardizes findings under canonical `aid_v2_` / `fid_v2_` identity (including AWS ARN, GCP resource path, and Azure Resource ID cloud correlation), preserves all merged scanner evidence in `.vpp.db`, automates `assets.yaml` / `assets.d/` compilation and drift auditing (`vpp assets`), enforces fail-closed OpenVEX/CycloneDX VEX governance (`--vex`), orchestrates pre-patch BOD 26-04 3-day forensic triage (`vpp triage plan|pack|verify`, gating 3-day waivers on `CLEAN_NO_IOC_DETECTED` evidence), catches stale deferral assumptions, Pre-KEV momentum, and unverified 3-day triage (`vpp diff --fail-on stale-assumption`, `vpp diff --fail-on pre-kev`, `vpp diff --fail-on triage-unverified`), lets teams model patch outcomes before opening tickets (`vpp simulate`), seals verifiable `RemediationHandoff@1.0` contracts (`vpp diff --verify-handoff`), and produces self-contained Decision Defense Dossiers and verified `RunManifest` chains.

## Philosophy and Principles

- **Context-Driven Prioritization**: Combines exploitability (KEV, EPSS v5 + Pre-KEV breakout signals, verified exploits), asset context (`assets.yaml` CIDR/glob/alias rules, `vpp assets` inventory compilers, and `--nmap` open ports), Signal Reliability (`detection_mode`), and organizational deferral policies (`decisions.yaml`).
- **Explainability**: Every finding retains a structured `score_trace` (including `ACI@3.0` top-K attributions when ML runs in `shadow` or `active` mode), SSVC decision path (`--profile bod-26-04` or `default`), playbook routing trace (`triage_archetype_v1_core`), and merged multi-scanner evidence viewable in `vpp gui`, `vpp ui`, `vpp mcp`, and Decision Defense Dossiers.
- **Assistive Guide, Configurable by Design**: VulnParse-Pin's risk scores, ML predictions, What-If simulations, and forensic triage verdicts (including `CLEAN_NO_IOC_DETECTED`) are assistive guides—never guarantees of non-compromise or compliance. Teams should always independently validate findings and customize `assets.yaml`, `config.yaml`, `scoring.json`, `tn_triage.json`, `decisions.yaml`, `--ml-mode`, and custom `--playbook-dir` playbooks to fit their organization's priorities (see [Known Limitations](Known%20Limitations.md)).
- **Permissive Open Source (`Apache-2.0`)**: Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0** with zero copyleft Python runtime dependencies, enabling internal, embedded, CI/CD, and commercial MSSP workflows. (Legacy `v1.0.0–v1.2.2` releases remain under `AGPL-3.0-or-later`.)
- **Secure-by-Design**: Enforces fail-closed path/symlink checks (`PermFileHandler`), `0o600` DuckDB/SQLite permissions, XXE-hardened streaming `lxml`, HMAC/SHA-256 verified offline caches and ML weights, CSV formula-injection sanitization, read-only-by-default `vpp mcp` and `vpp gui` (`127.0.0.1` + 256-bit `X-VPP-CSRF` + strict CSP), and read-only `vpp verify`.
- **Reproducibility & Auditability**: `RunManifest` v2 seals config hashes, ML model governance hashes, input/output SHA-256 digests, and an append-only SHA-256 hash-chained decision ledger (`ledger_events`).

## Who it is for (Four Core Use Cases)

- **DevSecOps & AppSec teams**: Compress cross-scanner alerts into minimal ranked patch actions (`Remediation@1.0`, `vpp simulate`) and gate CI/CD pipelines on new P1s, KEV matches, Pre-KEV breakouts, stale waivers, or unverified 3-day triage (`vpp diff --fail-on p1|p2|kev|pre-kev|stale-assumption|handoff-unverified|triage-unverified|none`)
- **AI / IDE & MCP workflows**: Place a read-only-by-default, workspace-confined, hash-logged policy-and-proof safety rail (`vpp mcp` + `ui://vpp/workbench.html` + `vpp_simulate_remediation`) between vulnerability scanners and autonomous coding or patching agents
- **Technical MSPs, vCISOs & pentesters**: Model live counterfactual patch plans (`vpp simulate`), share standalone zero-CDN `remediation_simulator.html` and Executive Roadmaps, inspect engagements in the core-install `vpp gui` browser workbench, and keep `assets.yaml` in sync via `vpp assets compile|audit|bootstrap` (`--fail-on none|shadow|stale-rules|any`)
- **Federal, GRC & air-gapped defenders**: Run zero-egress CISA BOD 26-04 SSVC triage (`--profile bod-26-04`), execute the 6-step 3-day forensic triage workflow (`vpp triage plan|pack|verify` with `7` shipped `TriagePlaybook@1.0` playbooks), enforce falsifiable waivers (`decisions.yaml` + `CLEAN_NO_IOC_DETECTED` verification), surface unmatched Shadow IT, and verify cryptographic `RunManifest` and `TriageEvidenceManifest@1.0` chains strictly read-only (`vpp verify`)

## Core capabilities

- **Supported Scanners**: Nessus XML/CSV, OpenVAS XML, Qualys XML/CSV, SARIF 2.1.0 (Trivy, Grype, Clair, Semgrep, CodeQL, Bandit), OCSF (`2002` Vulnerability Finding and `2003` Compliance Finding, including `.json.gz`/`.jsonl.gz`), Nuclei JSONL, and Nmap XML context
- **Threat Intelligence, VEX & Offline ML**: CISA KEV, FIRST EPSS v5 (with 90-day velocity slopes), NVD (CVSS v4.0/v3.x/v2.0), Exploit-DB, opt-in GHSA (`--ghsa`), optional offline OSV (`--osv`), VulnCheck KEV++ & ENISA EUVD overlays (`--vulncheck-kev`, `--euvd`, `vpp intel sync`), OpenVEX v0.2.0 & CycloneDX 1.5/1.6 VEX ingestion (`--vex`), and `3` signed `< 2 MB` distilled ML models (`aci_v3_core`, `pre_kev_v1_core`, `triage_archetype_v1_core` via `vpp ml`)
- **Automated CISA BOD 26-04 3-Day Forensic Triage (`vpp triage`)**: Ships `7` CISA 6-step `TriagePlaybook@1.0` YAML playbooks (Windows IIS/Exchange/ASP.NET RCE, Linux service/container privesc, Windows/Linux OS baselines, and `3` vendor-guided manual DFIR edge appliance playbooks for Fortinet FortiOS, Palo Alto PAN-OS, and Ivanti Connect Secure), compiles zero-interpolation PowerShell (`.ps1`) and POSIX `/bin/sh` (`.sh`) collectors, analyzes artifacts offline (`CLEAN_NO_IOC_DETECTED`, `SUSPICIOUS_ESCALATE_IR`, `INCONCLUSIVE_MISSING_ARTIFACTS`), and seals HMAC-capable `TriageEvidenceManifest@1.0` bundles
- **Inventory Compilers, GitOps Overlays & Drift Audit (`vpp assets`)**: Compile `assets.yaml` from NetBox JSON/CSV, AWS EC2, GCP Compute, Azure VM, ServiceNow (`servicenow-json`), Qualys Asset (`qualys-asset-xml`, `qualys-asset-json`), CrowdStrike (`crowdstrike-hosts-json`), generic CSV, and Nmap XML with idempotent `--merge`, honest `internet_facing: null` private-only defaults, `assets.d/` / `decisions.d/` GitOps overlay directories, zero-DB-write fragment exports (`vpp defer --fragment-dir`), and Shadow-IT audit/bootstrap
- **17-Table DuckDB Pass DAG**: `NmapAdapter@1.0`, `ACI@2.0` / `ACI@3.0`, `Scoring@3.0`, `Triage@2.0` (`default` and `bod-26-04` + fail-closed VEX governance + `triage_runs` waiver gate), `TopN@2.0`, `Remediation@1.0`, and `Summary@2.0`
- **Outputs, Handoffs, Simulation & Workbenches**: `.vpp.db` DuckDB workspace, HTML/MD Decision Defense Dossiers, HTML/MD Executive Roadmaps, standalone `remediation_simulator.html` (`--format simulator-html`), signed `RemediationHandoff@1.0` & `Agent-PR` bundles (`--format handoff-json|agent-pr-bundle`), BOD 26-04 `TriagePlan@1.0` kits & `TriageEvidenceManifest@1.0` bundles, closed-loop verification (`vpp diff --verify-handoff`), QBR/simulation reports (`vpp simulate`), PR Diff Comments, JSON (`namespace`/`flatten`), CSV (`full`/`analyst`/`audit`), `RunManifest` v2 (`vex_sha256`), signed webhooks, zero-dependency `vpp gui` (8-tab browser workbench with **8. Forensic Triage**, Overview 3-Day Readiness card, `Sec-Fetch-Site`, and OCC `409 Conflict` guards), optional `vpp ui` TUI, and scoped `vpp mcp` server (13 tools: 8 read + 5 write, 6 `--mcp-scopes` including `triage`, `--allowed-host`)

## Architecture

```mermaid
graph TD
    A["Scanner Reports (Nessus/OpenVAS/Qualys/SARIF/OCSF/Nuclei) + Nmap + assets.d/ + decisions.d/ + VEX"] --> B["Bounded Sniffing & Streaming Parsers (iter_batches)"]
    B --> C["17-Table DuckDB Workspace (.vpp.db): Canonical aid_v2/fid_v2 + Cloud Correlation + Dedup"]
    C --> D["Matched-CVE/PURL Enrichment Snapshots (NVD/EPSS v5 + Velocity/KEV/ExploitDB/GHSA/OSV/VulnCheck/EUVD)"]
    D --> E["Pass DAG: NmapAdapter@1.0 -> ACI@3.0 -> Scoring@3.0 -> Triage@2.0 -> TopN@2.0 -> Remediation@1.0 -> Summary@2.0"]
    E --> F["BOD 26-04 Triage (vpp triage -> TriagePlan@1.0 -> Collectors -> TriageEvidenceManifest@1.0 -> triage_runs)"]
    E --> G["DiffEngine (vpp diff + --verify-handoff + triage-unverified), Assets Audit (vpp assets) & RunManifest v2 Ledger"]
    E --> H["Outputs & Workbenches: Dossiers, Roadmaps, Simulator HTML, Handoff/Agent-PR, vpp gui, vpp ui, vpp mcp"]
```

See [Architecture](Architecture.md), [Pipeline System](Pipeline%20System.md), and [Detection and Parsing](Detection%20and%20Parsing.md) for deep technical details.

## Performance

VulnParse-Pin **v2.2.0** builds on the v2.0 high-volume DuckDB engine using streaming `lxml`, chunked `JSONDecoder.raw_decode` SARIF and OCSF (`.gz`) parsing, DuckDB `appender` bulk writes, validated DuckDB resource pragmas (`VPP_DUCKDB_MEMORY_LIMIT`, `VPP_DUCKDB_THREADS`), post-commit `VppDatabase.checkpoint()`, bounded two-phase Dossier/simulator queries, and parameterized SQL queries. Full-lifecycle `1,000,000`-finding scale telemetry, 4-layer accuracy scorecard results (`46.03%` alert-volume reduction at 80% recall vs `CVSS >= 7.0` at `cutoff_year=2025`), and historical `v2.0` / `v1.x` baselines are documented in [Benchmarks](Benchmarks.md) and [Performance Optimizations](Performance%20Optimizations.md).

## Getting started

Read [Getting Started In 5 Minutes](Getting%20Started%20In%205%20Minutes.md) for a 2-second `vpp demo` walkthrough, or jump straight to:

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md)
- [Installation](Installation.md)
- [Usage](Usage.md)
- [Workflow Examples](Workflow%20Examples.md)
- [Deployment Options](Deployment%20Options.md)
- [Upgrade and Migration](Upgrade%20and%20Migration.md)
- [Licensing](Licensing.md)
- [Mission Statement](Mission%20Statement.md) & [Why VulnParse-Pin Exists](Why%20VulnParse-Pin%20Exists.md)
