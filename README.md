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

<p align="center"><a href="https://vulnparse-pin.com">Website</a> • <a href="https://vulnparse-pin.com/docs">Documentation</a> • <a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md">Overview</a> • <a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md">Input Scan Schemas</a> • <a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md">Getting Started</a> • <a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md">Changelog</a> • <a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md">Licensing</a> • <a href="https://github.com/sponsors/QT-Ashley">Sponsor</a></p>

![Static Badge](https://img.shields.io/badge/VulnParsePin-vpp-D91E2A?style=plastic&logo=github) ![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg) ![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg) ![Release Version](https://img.shields.io/github/v/tag/QT-Ashley/VulnParse-Pin) ![Last Commit](https://img.shields.io/github/last-commit/QT-Ashley/VulnParse-Pin) ![Issues](https://img.shields.io/github/issues/QT-Ashley/VulnParse-Pin) [![PyPI Downloads](https://static.pepy.tech/personalized-badge/vulnparse-pin?period=total&units=INTERNATIONAL_SYSTEM&left_color=BRIGHTGREEN&right_color=BRIGHTGREEN&left_text=PyPi+downloads)](https://pepy.tech/projects/vulnparse-pin) [![CodeQL](https://github.com/QT-Ashley/VulnParse-Pin/actions/workflows/codeql.yml/badge.svg)](https://github.com/QT-Ashley/VulnParse-Pin/actions/workflows/codeql.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/QT-Ashley/VulnParse-Pin/badge)](https://scorecard.dev/viewer/?uri=github.com/QT-Ashley/VulnParse-Pin) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17524/badge)](https://www.bestpractices.dev/projects/17524) [![vpp-mcp MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin/badges/score.svg)](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin)

> ⭐ **If you find VulnParse-Pin useful, consider starring it on [GitHub](https://github.com/QT-Ashley/VulnParse-Pin) or [sponsoring development on GitHub Sponsors](https://github.com/sponsors/QT-Ashley).** Starting with v2.0.0, VulnParse-Pin is licensed under Apache-2.0 with zero copyleft runtime dependencies (earlier v1.0.0–v1.2.2 releases remain under AGPL-3.0-or-later).

> **Verified Accuracy & Scale:** **46.03% fewer alerts** vs. CVSS >= 7.0 at 80% exploit recall (**39.18% fewer** at 90% recall across 534 unseen 2025–2026 CVEs), **88.70% cross-scanner duplicate collapse** with **100% extraction and 0 false merges**, and **1,000,000 findings processed end-to-end in under 5 minutes** (297.3s ingest & score) within **12.0 GiB peak RAM**. See the [v2.2 Accuracy & Scale Reports](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports).

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif" alt="VulnParse-Pin v2.2.0 offline MCP agent, closed-loop handoff, and browser GUI workbench demo" width="900"><br>
  <em>Offline MCP agent, closed-loop handoff, and 8-tab browser workbench demo — <a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/demo/vpp-demo.tape">view VHS recording script</a>.</em>
</p>

---

## Try It in 10 Seconds (No Scan Files Needed)

```bash
pipx install vulnparse-pin && vpp demo --gui                  # Local browser GUI (core install)
pipx install "vulnparse-pin[ui]" && vpp demo                  # Interactive terminal TUI
# Zero-install Docker (writes vpp_demo_output/dossier.html into current directory)
docker run --rm --user "$(id -u):$(id -g)" --tmpfs /cache:rw,noexec,nosuid -v "$PWD:/work" \
  ghcr.io/qt-ashley/vulnparse-pin:2.2.0 demo --no-ui --output-dir /work/vpp_demo_output
```

Runs 100% offline against bundled Nessus, Trivy, Nuclei, Semgrep, and Nmap sample scans—no telemetry, account, or outbound network access required.

---

## Day-1 Quickstart: Scan → Prioritize → Patch & Verify

No config file, server, or API key needed—VulnParse-Pin auto-detects scanner formats into a local .vpp.db workspace with shipped CISA KEV, FIRST EPSS, and SSVC defaults.

```bash
vpp scan trivy.sarif nessus.nessus openvas.xml                # 1. Ingest & deduplicate exports
vpp gui                                                       # 2. Triage in browser (or: vpp ui)
vpp export --format dossier-html --output out/dossier.html    # 3. Export patch plan & proof
vpp diff                                                      #    Prove fixes closed on next scan
```

Supports SARIF 2.1.0 (Trivy, Grype, Semgrep, OpenGrep, CodeQL, Snyk, Syft), Nessus, Qualys, OpenVAS, Nuclei, Nmap, and AWS, Google Cloud, and Azure OCSF feeds.

---

## Pick Your 5-Minute Track

| Role | What You Do in 5 Minutes | Full Guide |
| --- | --- | --- |
| **Solo SysAdmin / Power Users** | Fuse multi-scanner exports on one workstation, generate the shortest patch list, and launch the browser GUI | [Solo SysAdmin Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20Solo%20SysAdmin%20and%20Power%20Users.md) |
| **MSP / Pentester** | Isolate client workspaces, catch Shadow IT drift, simulate patch plans, and export offline executive roadmaps | [MSP & Pentester Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20MSP%20and%20Pentester.md) |
| **DevSecOps / CI / SRE** | Gate pull requests with GitOps asset/waiver folders, VEX overrides, verified handoff bundles, and scoped MCP | [DevSecOps, CI & SRE Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md) |
| **Federal / FCEB Operators** | Run air-gapped CISA BOD 26-04 triage, collect pre-patch 3-day forensic kits, and seal signed evidence bundles | [FCEB Operators Quickstart](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Quickstart%20-%20FCEB%20Operators.md) |

<details>
<summary>Copy-paste 5-minute CLI snippets for all 4 roles</summary>

**1. Solo SysAdmin / Power Users**
```bash
vpp scan homelab.nessus containers.trivy.sarif --nmap lan_nmap.xml \
  --db .vpp.db --run-id week1 --output-dossier out/dossier --output-runmanifest out/runmanifest.json
vpp assets bootstrap --db .vpp.db --all-assets --output assets.yaml
vpp simulate --db .vpp.db --goal clear-kev --output-md out/patch_plan.md
vpp gui --db .vpp.db --assets assets.yaml
```

**2. MSP / Pentester**
```bash
vpp assets compile client_inventory.json --source auto --output assets.yaml
vpp scan external.nessus webapp.nuclei.jsonl containers.trivy.sarif --nmap external_nmap.xml \
  --assets assets.yaml --db client_acme.vpp.db --run-id initial --output-runmanifest out/runmanifest.json
vpp assets audit --db client_acme.vpp.db --assets assets.yaml --fail-on shadow --output-md out/shadow_it_audit.md
vpp simulate --db client_acme.vpp.db --goal risk-pct --target-risk-pct 80 --output-html out/remediation_simulator.html
vpp export --db client_acme.vpp.db --format roadmap-html --output out/executive_roadmap.html
```

**3. DevSecOps / CI / SRE**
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

**4. FCEB Operators (BOD 26-04)**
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
</details>

---

## Installation

### Python CLI (pipx or pip)

```bash
pipx install vulnparse-pin              # Core CLI, browser GUI, and built-in MCP server
pipx install "vulnparse-pin[ui]"        # Adds the interactive terminal TUI
python -m venv .venv && source .venv/bin/activate && pip install "vulnparse-pin[ui,mcp,ml]"
```

### Docker / OCI Container (GHCR — Linux amd64 & arm64)

Run as a non-root, read-only-compatible hardened container (see [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md) for Docker Compose and Kubernetes CronJob manifests):

```bash
mkdir -p .vpp-cache
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user "$(id -u):$(id -g)" --tmpfs /tmp:rw,noexec,nosuid \
  -v "$PWD:/work" -v "$PWD/.vpp-cache:/cache" \
  ghcr.io/qt-ashley/vulnparse-pin:2.2.0 demo --no-ui --output-dir /work/vpp_demo_output
```

The image defaults to UID/GID 10001; passing `--user "$(id -u):$(id -g)"` avoids Linux bind-mount permission errors. To open the browser workbench from Docker, map `-p 127.0.0.1:8787:8787` and run `gui --db /work/.vpp-demo.db --host 0.0.0.0 --no-open --auth-token-env VPP_GUI_TOKEN --allowed-host localhost` with `-e VPP_GUI_TOKEN=<16+-char-secret>` (required whenever the GUI binds off loopback).

### MCP Server (Claude Code, Cursor, Antigravity & MCP Hosts)

The MCP server (`vpp mcp`) is built into the core package using pure Python stdlib JSON-RPC 2.0 (zero external MCP SDK required). It opens workspaces read-only by default with 8 read tools and 5 opt-in write tools across 6 permission scopes, 4 guided prompts, and prompt-injection sanitization. Published as io.github.QT-Ashley/vulnparse-pin in the MCP Registry and indexed on Glama.

```bash
uvx vulnparse-pin mcp --transport stdio --db .vpp.db   # Run directly with uvx (no pre-install)
vpp mcp --db .vpp.db --transport stdio                 # Via an installed CLI
docker run -i --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid -v "$PWD:/work" \
  ghcr.io/qt-ashley/vulnparse-pin:2.2.0 mcp --transport stdio --db /work/.vpp.db
```

Client manifests and tool documentation: [MCP Plugin Guide](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/plugins/vpp-mcp) • [Registry Manifest (server.json)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/server.json)

### Homebrew (macOS & Linux)

```bash
brew install qt-ashley/tap-vpp/vulnparse-pin
```

<details>
<summary>Debian/Ubuntu (APT), RHEL/Rocky/Fedora (DNF/RPM), and From Source</summary>

**Debian, Ubuntu & Kali (Signed APT Repository)**
```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkg.vulnparse-pin.com/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/vulnparse-pin.gpg
echo "deb [signed-by=/usr/share/keyrings/vulnparse-pin.gpg] https://pkg.vulnparse-pin.com/apt stable main" | sudo tee /etc/apt/sources.list.d/vulnparse-pin.list > /dev/null
sudo apt-get update && sudo apt-get install -y vulnparse-pin
```

**RHEL, Rocky, AlmaLinux & Fedora (Signed DNF/RPM Repository)**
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

**From Source (development, test suite & benchmarks)**
```bash
git clone https://github.com/QT-Ashley/VulnParse-Pin.git && cd VulnParse-Pin && pip install -e ".[dev,ui,mcp,ml]" && pytest -q
```
</details>

See the [Installation Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Installation.md) for air-gapped offline setup and [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases) for signed DEB/RPM packages and SLSA attestations.

---

## Proven Accuracy & 1M-Scale Benchmarks

- **Temporal Backtest (534 unseen 2025–2026 CVEs):** Trained on 2020–2024 data with zero leakage, cuts alert volume by **46.03%** at 80% exploit recall vs. CVSS >= 7.0 (197 vs. 365 alerts) and **39.18%** at 90% recall (222 vs. 365).
- **Extraction & Deduplication:** **100%** extraction with zero silent drops, **0 false merges**, and **88.70% duplicate collapse** across all 11 supported scanner and cloud feeds (3,247 raw rows collapsed to 367 unique findings in 0.38s).
- **Live 6-Scanner Lab:** Compressed **259 raw alerts into 14 ranked actions**—**2 container rebuilds cleared 100% of CISA KEVs**, the **top 3 actions cut 95.8% of operational risk**, and drift checks caught 2 invalidated waivers.

| Raw Findings | Unique Findings | Assets (Shadow IT) | Ingest & Score | Patch Handoff | UI Query | Report Export | Patch Verify | Peak Memory | DB Size |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 250,000 | 201,435 | 1,007 (149) | 68.6s | 6.4s | 1.56s | 5.3s | 14.5s | 4.9 GiB | 275 MiB |
| 500,000 | 342,395 | 1,207 (178) | 116.1s | 10.1s | 1.94s | 6.6s | 23.5s | 7.6 GiB | 472 MiB |
| 1,000,000 | 560,706 | 1,207 (178) | 297.3s | 16.3s | 2.30s | 8.1s | 38.1s | 12.0 GiB | 723 MiB |

Reports: [v2.2 Validation Reports](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/v22-accuracy-and-scale-reports) • [6-Scanner Showcase Reports](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports) • [Operational Validation Case Study](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md) • [Accuracy and Validation Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md)

---

## Ready to Scale? (Day-30 Capabilities)

- **Asset & CMDB Context:** Compiles asset inventories from 11 real sources—NetBox JSON/CSV, AWS EC2, Google Compute, Azure VM, ServiceNow, Qualys XML/JSON, CrowdStrike, CSV, and Nmap—with Shadow IT drift detection.
- **Falsifiable Risk Deferrals & GitOps:** Manage asset rules and time-bound risk waivers as reviewable YAML fragments inside assets.d/ and decisions.d/ folders with automatic alerts when assumptions break.
- **Native VEX Governance:** Apply OpenVEX and CycloneDX statements to suppress non-applicable findings while fail-closed safety overrides ensure active exploitation is never hidden.
- **Automated CISA BOD 26-04 3-Day Forensic Triage:** Generate pre-patch collection kits across 7 built-in playbooks with read-only PowerShell and POSIX collection scripts, offline IOC checks, and tamper-evident signed evidence bundles.
- **Closed-Loop Remediation Handoffs & CI Gates:** Export prompt-sanitized pull-request handoff bundles, simulate patch impact offline, verify closure automatically on follow-up scans, and fail CI on new KEVs or stale waivers.
- **Hardened MCP Server & 8-Tab Browser Workbench:** Triage findings, run what-if simulations, promote Shadow IT hosts, copy GitOps fragments, and inspect forensic kits locally via the built-in browser GUI or least-privilege MCP server.

VulnParse-Pin evaluates **network and operational reachability** using open ports, asset exposure rules, and VEX context—not source-code call-graph reachability or kernel runtime tracing.

Explore all 66 guides at [vulnparse-pin.com/docs](https://vulnparse-pin.com/docs) • [Docs Index](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/index.md) • [Input Scan Schemas](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Input_Scan_Schemas.md) • [CI Templates](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/ci) • [BOD 26-04 Forensic Triage Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/BOD%2026-04%20Forensic%20Triage%20Tutorial.md) • [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md) • [Architecture](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md) & [ADRs](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/documentation/docs/adr)

---

## Support, Sponsoring & Security

- **Sponsor:** [GitHub Sponsors (@QT-Ashley)](https://github.com/sponsors/QT-Ashley) • [Star on GitHub](https://github.com/QT-Ashley/VulnParse-Pin)
- **Contact:** [info@vulnparse-pin.com](mailto:info@vulnparse-pin.com) (general & enterprise) • [support@vulnparse-pin.com](mailto:support@vulnparse-pin.com) (technical support)
- **Security:** [Private Vulnerability Reporting](https://github.com/QT-Ashley/VulnParse-Pin/security/advisories/new) or [security@vulnparse-pin.com](mailto:security@vulnparse-pin.com) ([Security Policy](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md))

### Field Testers & Design Partners

Running VulnParse-Pin in a real lab, CI pipeline, MSP workflow, or air-gapped environment? Open a [GitHub Discussion](https://github.com/QT-Ashley/VulnParse-Pin/discussions) or reach out via [vulnparse-pin.com](https://vulnparse-pin.com) with sanitized schema edge cases for priority parser fixes, roadmap input, and optional acknowledgments credit.

---

## License

Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0**—permissive for internal operations, MSSP/consulting engagements, CI/CD gates, commercial embedding, and hosted services. Earlier v1.0.0–v1.2.2 releases remain under AGPL-3.0-or-later. See [LICENSE](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/LICENSE), [NOTICE](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/NOTICE), and the [Licensing Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md).

---

## Disclaimers

> [!IMPORTANT]
> **Assistive Decision-Support Only (No Guarantee of Security, Non-Compromise, or Compliance):**
> VulnParse-Pin is an **assistive prioritization, simulation, and forensic triage guide**—never a guarantee that an asset is uncompromised, unexploitable, patched safely, or regulatorily compliant.
>
> - **Independent Validation Required:** Risk scores, prioritization and BOD 26-04 tiers, machine-learning predictions, what-if patch simulations, collection scripts, and forensic triage verdicts (including clean no-IOC results) reflect only the configured rules, scanner inputs, and point-in-time artifacts you provide. Always perform independent human validation, threat hunting, change testing, and authorized incident response.
> - **Sensible Defaults, Highly Configurable:** Out-of-the-box defaults are designed as a practical starting baseline, not universal ground truth. Tailor your asset rules, configuration, scoring and triage policies, risk waivers, machine-learning modes, and custom forensic playbooks to fit your organization's architecture, risk tolerance, and operational priorities.

VulnParse-Pin is provided *"as is"*, without warranties or conditions of any kind, as described in Sections 7 and 8 of the Apache License, Version 2.0. Users are solely responsible for verifying scanner outputs, threat-intelligence feed terms, forensic findings, and remediation actions within authorized environments.
