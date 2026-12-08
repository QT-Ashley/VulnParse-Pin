<!-- markdownlint-disable MD009 MD026 MD032 MD033 MD041 MD045 -->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp-logo-light.svg">
    <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp_logo_pack_transparent/logo.svg" alt="VulnParse-Pin logo" width="136">
  </picture>
</p>

<h1 align="center">VulnParse‑Pin v2.1.1</h1>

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
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-decision-dossier.png" alt="VulnParse-Pin v2.1.1 Decision Defense Dossier (dossier.html)" width="920">
</p>

## What is VulnParse-Pin?

**VulnParse-Pin (`vpp`)** is an offline-first vulnerability triage and decision-support CLI that consolidates scan results from infrastructure, container, web, and code scanners into a single, explainable remediation plan. It runs locally with zero telemetry, zero SaaS lock-in, and no outbound network traffic required in air-gapped environments.

DevSecOps and AppSec engineers use `vpp` to collapse cross-scanner alert floods into ranked patch actions and CI policy gates; MSPs, vCISOs, and pentesters use it to run live what-if patch simulations and deliver self-contained client roadmaps; federal and GRC teams use it for CISA BOD 26-04 triage and cryptographically verified audit trails; and AI/IDE teams expose it read-only over MCP as a policy-and-proof guardrail.

1. **Ingest & Deduplicate:** Streams reports from Nessus, OpenVAS, Qualys, Trivy/Grype/Semgrep/CodeQL SARIF, Nuclei, and Nmap into one local DuckDB workspace (`.vpp.db`), merging duplicate detections while preserving every scanner's raw evidence.
2. **Enrich & Score Offline:** Layers CISA KEV, FIRST EPSS v5 (with 90-day velocity and Pre-KEV early warnings), NVD/GHSA/OSV CVSS provenance, Exploit-DB, asset exposure (`assets.yaml` + `--nmap`), and scanner reliability into transparent risk scores.
3. **Prioritize & Simulate Patches:** Applies operational or CISA BOD 26-04 SSVC triage rules, checks waiver assumptions (`decisions.yaml`), and groups findings into a minimal ranked patch plan you can test offline with `vpp simulate`.
4. **Prove & Share:** Exports self-contained HTML/Markdown Decision Defense Dossiers, Executive Roadmaps, interactive What-If Simulators, and a SHA-256 hash-chained `RunManifest` verified strictly read-only via `vpp verify`.

## Try It Offline in 60 Seconds

```bash
# Built-in local browser GUI (works with core install — zero Node, Electron, or extra deps)
pipx install vulnparse-pin && vpp demo --gui

# Or launch the interactive Textual terminal workbench (TUI)
pipx install "vulnparse-pin[ui]" && vpp demo
```

*(Headless / CI mode without launching a UI: `pipx install vulnparse-pin && vpp demo --no-ui`.)*

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif" alt="VulnParse-Pin v2.1.1 interactive offline demo" width="900">
</p>

`vpp demo` runs **100% offline in under 2 seconds** against a bundled multi-scanner sample pack (Nessus, Trivy, Nuclei, Semgrep, Nmap, asset rules, deferral waivers, and miniature threat-intel snapshots):

- Deduplicates overlapping findings into `.vpp-demo.db`, scores both CVE threats and non-CVE exposures under the `default` profile (pass `--profile bod-26-04` for CISA BOD 26-04 SSVC), and flags unmatched Shadow IT and stale waivers.
- Groups active findings into a minimal ranked patch plan so you can test patch impact interactively before opening tickets.
- Exports offline HTML/Markdown dossiers, an executive roadmap, a standalone what-if simulator, and a SHA-256 hash-chained `runmanifest.json` into `vpp_demo_output/`, then opens the browser GUI (`--gui`) or terminal workbench.

*(Demo capture: [`vpp-demo.gif`](https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif) • VHS script: [`vpp-demo.tape`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/demo/vpp-demo.tape).)*

## Why Teams Use VulnParse-Pin

| Traditional Scanners & Spreadsheets | VulnParse-Pin v2.1.1 (`vpp`) |
| --- | --- |
| Flat CVSS sorting and alert overload | Real-world risk scoring combining CISA KEV, EPSS v5 + velocity, verified exploits, exposure, and scanner reliability |
| Hundreds of per-CVE tickets | Compresses findings into a minimal ranked patch set with verifiable counterfactual risk reduction (`vpp simulate`) |
| Black-box risk numbers | Auditable score traces, clear CVSS provenance (`NVD > CNA > GHSA > OSV > Scanner`), and SHA-256 `RunManifest` proof |
| Duplicate alerts across tools | Automatic cross-scanner deduplication in `.vpp.db` while retaining every scanner's raw detection evidence |
| Stale risk-acceptance spreadsheets | Falsifiable waivers (`decisions.yaml`) caught by `vpp diff --fail-on stale-assumption\|pre-kev` plus automated `vpp assets` drift audits |
| Hours building client or audit decks | One-command offline HTML/Markdown Dossiers, Executive Roadmaps, interactive Simulators, and built-in `vpp gui` |

> **Proven Offline Across 6 Real Scanners (`v2.1.0` Validation Showcase):** Combining live outputs from **Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, and Greenbone/OpenVAS** across 5 targets (3 managed + 2 Shadow IT), `vpp` collapsed **259 raw rows** into **243 deduplicated findings** and **14 ranked patch actions** — where **2 container rebuilds cleared 100% of CISA KEVs** (`4 -> 0`, `54.9%` risk cut), the **Top 3 rebuilds eliminated 95.8% of total operational risk** (`232` findings), and `vpp diff --fail-on stale-assumption` caught **2 invalidated deferrals** (`exit 2`). See the [**Operational Validation Case Study**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md), [**Executive Validation Report**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/executive_validation_report.md), and all 10 sanitized deliverables in [**`examples/validation-reports/`**](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports).

## Core Capabilities

- **Multi-Scanner Streaming Ingestion:** Hardened streaming parsers for Nessus XML/CSV, OpenVAS/GVM XML, Qualys VMDR XML/CSV, Nmap XML, SARIF 2.1.0 (Trivy, Grype, Semgrep, OpenGrep, CodeQL, Snyk, Syft), and Nuclei JSONL — scaling up to `50 GiB` with `--allow-large`. See [**Input Scan Schemas**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md).
- **Offline Threat Intelligence & Explainable ML:** Hydrates local signed caches for CISA KEV, FIRST EPSS v5 (with 90-day velocity and Pre-KEV breakout alerts), NVD CVSS v2/v3/v4, Exploit-DB, GHSA, and OSV alongside `< 2 MB` signed distilled ML models (`vpp ml`, defaulting to non-intrusive `shadow` mode).
- **Minimum-Patch Optimization & What-If Simulation (`vpp simulate`):** Groups active findings into ranked package upgrades, container rebuilds, service fixes, and code locations, letting teams simulate goals (`clear-kev`, `clear-p1`, `risk-pct`) and export shareable standalone HTML simulators.
- **Automated Asset Inventory & Drift Auditing (`vpp assets`):** Compiles `assets.yaml` rules from NetBox JSON/CSV, AWS EC2, GCP Compute, Azure VM, generic CSV, or Nmap XML with safe `--merge` (preserving manually pinned overrides) and Shadow-IT drift gates (`vpp assets audit`).
- **CISA BOD 26-04 Triage & Stale-Waiver CI Gates (`vpp diff`):** Evaluates operational or `--profile bod-26-04` SSVC rules, enforces a static-SAST P1-cap guardrail, and fails CI (`exit 2`) whenever new KEVs, Pre-KEV breakouts, or invalidated deferral assumptions appear.
- **Zero-Dependency Local GUI (`vpp gui`), Terminal UI (`vpp ui`), & Agentic MCP (`vpp mcp`):** Inspect findings, run simulations, and export reports in a localhost 7-tab browser workbench (read-only by default, zero Node/CDN), optional Textual TUI, or read-only-by-default MCP server (`stdio` / `streamable-http`; see [`plugins/vpp-mcp/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/plugins/vpp-mcp)).
- **Audit-Ready Offline Reports & Cryptographic Proof (`vpp verify`):** Generates zero-CDN HTML/Markdown Decision Defense Dossiers, Executive Roadmaps, CSV/JSON exports, and SHA-256 hash-chained `RunManifest` artifacts verified strictly read-only.

## Common Workflows

**1. DevSecOps & CI Security Gate (Compress Alerts + Catch Stale Waivers)**

```bash
trivy fs . --scanners vuln,misconfig --format sarif --output trivy.sarif
vpp scan trivy.sarif --assets assets.yaml --decisions decisions.yaml --profile bod-26-04 --db .vpp.db --output-dossier out/dossier
vpp simulate --db .vpp.db --goal clear-kev --output-html out/remediation_simulator.html
vpp diff --db .vpp.db --decisions decisions.yaml --fail-on stale-assumption --output-pr-comment out/pr_comment.md
```

**2. AI / IDE & MCP Agents (Read-Only Policy & Proof Rail)**

```bash
vpp mcp --db .vpp-demo.db --transport stdio
# Optional write-enabled local HTTP mode (logs hash-chained ledger events)
vpp mcp --db .vpp-demo.db --transport streamable-http --host 127.0.0.1 --port 8765 --allow-write --decisions decisions.yaml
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

Templates & recipes: [GitHub Actions](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml) • [GitLab CI](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml) • [`examples/`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md)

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
  ghcr.io/qt-ashley/vulnparse-pin:2.1.1 demo --no-ui --output-dir /work/vpp_demo_output

# From source (development, test suite & benchmarks)
git clone https://github.com/QT-Ashley/VulnParse-Pin.git && cd VulnParse-Pin && pip install -e ".[dev,ui,mcp,ml]" && pytest -q
```

See [Installation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Installation.md) and [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md) for air-gapped wheelhouses, Docker Compose, Kubernetes `CronJob`, and `systemd` setups.

## Scope & Scale Benchmarks

- **Honest Reachability Boundary:** VulnParse-Pin evaluates **network and operational reachability** using confirmed Nmap open ports (`--nmap`), declarative `assets.yaml` exposure rules, attack-capability signals, and scanner reliability weighting (`v2.2` adds OpenVEX/CycloneDX VEX ingestion). It does **not** perform AST source-code call-graph reachability analysis or eBPF kernel execution tracing.
- **DuckDB Scale Baseline (`v2.0` Engine, `benchmarks/bench_scale.py`):** Measured on `2026-11-24T14:34:55Z` (Python `3.12.3`, Linux x86_64 WSL2, 32 CPUs, `--profile bod-26-04`, `batch_size=10000`) across mixed Nessus, Trivy, Nuclei, Semgrep, and Nmap inputs (`v2.1.0` builds directly on this engine). See [`benchmarks/bench_scale.py`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/benchmarks/bench_scale.py) and [Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Benchmarks.md).

| Raw Findings | Unique Findings | Assets (Shadow) | Total Time (s) | Throughput (raw/s) | Peak RSS (MiB) | `.vpp.db` (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 500,000 | 335,758 | 1,170 (178) | 87.362 | 5,723.3 | 2,364.70 | 278.76 |
| 700,000 | 420,846 | 1,170 (178) | 211.531 | 3,309.2 | 2,633.21 | 351.26 |

## Documentation

| Category | Guides & References |
| --- | --- |
| **Start & Operate** | [Official Docs Portal (vulnparse-pin.com/docs)](https://vulnparse-pin.com/docs) • [Docs Index](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/index.md) • [Overview](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md) • [Getting Started (5 Min)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md) • [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md) • [Usage](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Usage.md) • [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md) • [Upgrade & Migration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Upgrade%20and%20Migration.md) |
| **Schemas & Inputs** | [**Input Scan Schemas**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md) • [Detection & Parsing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Detection%20and%20Parsing.md) • [ScanResult & DuckDB Schemas](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ScanResult_Schema.md) • [Output Interpretation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Output%20Interpretation.md) • [RunManifest](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/RunManifest.md) |
| **Validation & Deep Dives** | [6-Scanner Validation Case Study](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md) • [Architecture](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md) • [Pipeline](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Pipeline%20System.md) • [Scoring Deep Dive](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Scoring%20and%20Prioritization%20Deep%20Dive.md) • [ACI](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ACI%20Feature%20Explanation.md) • [ML Calibration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ML%20Calibration%20and%20Benchmarks.md) • [Security Features](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Security%20Features.md) • [ADR-0003 (MCP)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0003-mcp-agentic-seam.md) • [ADR-0004 (ML)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0004-explainable-offline-ml.md) |
| **Project & Community** | [Roadmap](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/ROADMAP.md) • [Changelog](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md) • [Contributing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CONTRIBUTING.md) • [Code of Conduct](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CODE_OF_CONDUCT.md) • [Security Policy](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md) • [Testing Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Testing%20Guide.md) • [Licensing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md) |

## Support, Sponsoring & Security

- **Sponsor open-source development:** [GitHub Sponsors (`@QT-Ashley`)](https://github.com/sponsors/QT-Ashley) • [Star on GitHub](https://github.com/QT-Ashley/VulnParse-Pin)
- **Enterprise, MSSP & custom support inquiries:** [info@vulnparse-pin.com](mailto:info@vulnparse-pin.com) (general & enterprise) • [support@vulnparse-pin.com](mailto:support@vulnparse-pin.com) (technical support)
- **Vulnerability disclosures:** [GitHub Private Vulnerability Reporting](https://github.com/QT-Ashley/VulnParse-Pin/security/advisories/new) or [security@vulnparse-pin.com](mailto:security@vulnparse-pin.com) (see [`SECURITY.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md))

## License

Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0** (`Apache-2.0`) — permissive for internal security operations, MSSP/consulting engagements, CI/CD gates, commercial embedding, and hosted services. Historical `v1.0.0–v1.2.2` releases remain under `AGPL-3.0-or-later`. See [`LICENSE`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/LICENSE), [`NOTICE`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/NOTICE), and [Licensing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md).

## Disclaimers

VulnParse-Pin is provided *"as is"*, without warranties or conditions of any kind, as described in Sections 7 and 8 of the Apache License, Version 2.0. VulnParse-Pin assists with vulnerability intelligence and triage prioritization and should be used alongside validation and authorized security operations; users are responsible for verifying external scanner outputs, threat-intelligence feed terms, and remediation actions.
