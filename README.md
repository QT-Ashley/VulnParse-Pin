<!-- markdownlint-disable MD009 MD026 MD032 MD033 MD041 MD045 -->

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/assets/logos/vpp_logo_pack_transparent/logo.svg" width="420">
</p>

<h1 align="center">VulnParse‑Pin v2.1.0</h1>

<p align="center">
<strong>Turn 100,000 noisy Trivy, OpenVAS, Nuclei, and Nessus alerts into a defensible 20-item patch list—offline, in seconds.</strong>
</p>

<p align="center">
Normalize • Enrich • Prioritize • Defend • Diff
</p>

<p align="center">
<a href="https://qt-ashley.github.io/VulnParse-Pin/">Documentation</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md">Overview</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Features.md">Features</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md">Architecture</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md">Getting Started</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md">Changelog</a> •
<a href="https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md">Licensing</a>
</p>

![Static Badge](https://img.shields.io/badge/VulnParsePin-vpp-0096FF?style=plastic&logo=github)
![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)
![Python Version](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Security](https://img.shields.io/badge/security-audited-green.svg)
![Release Version](https://img.shields.io/github/v/tag/QT-Ashley/VulnParse-Pin)
![Last Commit](https://img.shields.io/github/last-commit/QT-Ashley/VulnParse-Pin)
![Stars](https://img.shields.io/github/stars/QT-Ashley/VulnParse-Pin)
![Issues](https://img.shields.io/github/issues/QT-Ashley/VulnParse-Pin)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/vulnparse-pin?period=total&units=INTERNATIONAL_SYSTEM&left_color=BRIGHTGREEN&right_color=BRIGHTGREEN&left_text=PyPi+downloads)](https://pepy.tech/projects/vulnparse-pin)

> ⭐ **If you like VulnParse-Pin (`vpp`), consider leaving a star on [GitHub](https://github.com/QT-Ashley/VulnParse-Pin)** — it helps security engineers, pentesters, and air-gapped defenders find deterministic, zero-telemetry triage.

> **License Forward Cut (`v2.0.0+`):** VulnParse-Pin `v2.0.0` and later are licensed under **Apache-2.0** with zero copyleft Python runtime dependencies. Historical releases `v1.0.0–v1.2.2` remain licensed under `AGPL-3.0-or-later`.

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-decision-dossier.png" alt="VulnParse-Pin v2.1.0 Decision Defense Dossier (dossier.html)" width="920">
</p>
<p align="center">
  <em>Self-contained offline <strong>Decision Defense Dossier</strong> (<code>dossier.html</code>) — CISA KEV + EPSS v5 + CVSS provenance, stale-deferral invalidation alerts, shadow-asset disclosure, and SHA-256 <code>RunManifest</code> chain with zero external CDNs.</em>
</p>

---

## Try It Offline in 60 Seconds

```bash
# Built-in local browser GUI (works with core install — zero Node, Electron, or extra deps)
pipx install vulnparse-pin && vpp demo --gui

# Or launch the interactive Textual terminal workbench (TUI)
pipx install "vulnparse-pin[ui]" && vpp demo
```

*(Headless / CI installation without interactive UI launch: `pipx install vulnparse-pin` or `pip install vulnparse-pin`, then run `vpp demo --no-ui`.)*

<p align="center">
  <img src="https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif" alt="VulnParse-Pin v2.1.0 interactive offline demo" width="900">
</p>

`vpp demo` runs **100% offline in under 2 seconds** against a bundled multi-scanner sample pack (Nessus XML, Trivy SARIF, Nuclei JSONL, Semgrep SARIF, Nmap XML, pattern `assets.yaml`, `decisions.yaml`, and miniature EPSS v5 / KEV / NVD / GHSA snapshots):

- Deduplicates overlapping detections across scanners into a persistent `.vpp-demo.db` DuckDB workspace (`aid_v2_` / `fid_v2_`)
- Scores both **CVE Threat** (`Track A`) and **Non-CVE Exposure & Weakness** (`Track B`) under `--profile bod-26-04`, backed by `ACI@3.0` and Pre-KEV breakout scoring
- Groups active findings into a minimal ranked patch plan (`Remediation@1.0`) ready for counterfactual what-if simulation
- Flags **Unmatched Shadow Assets** and **Invalidated Deferrals** via `DiffEngine`
- Exports a self-contained **HTML + Markdown Decision Defense Dossier** (`dossier.html`, `dossier.md`), **Executive Roadmap** (`executive_roadmap.html`), **Interactive Remediation Simulator** (`remediation_simulator.html`), and cryptographic **RunManifest** (`runmanifest.json`) into `vpp_demo_output/`
- Launches either the zero-dependency localhost browser workbench (**`vpp demo --gui`**) or the interactive terminal workspace (**`vpp demo`** / **`vpp ui`**)

*(Demo screencast: [`documentation/img/vpp-demo.gif`](https://raw.githubusercontent.com/QT-Ashley/VulnParse-Pin/main/documentation/img/vpp-demo.gif) • VHS tape: [`documentation/demo/vpp-demo.tape`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/demo/vpp-demo.tape).)*

---

## Why VulnParse-Pin Exists

Vulnerability scanners answer: *"What alerts fired across my hosts, images, and repos?"*
They do not answer: **"Which 3–5 patch actions clear our highest real-world risk, which deferred waivers just went stale, and how do we prove it offline?"**

| Traditional Scanners & Spreadsheets | VulnParse-Pin v2.1.0 (`vpp`) |
| --- | --- |
| CVSS severity sorting & alert overload | Dual-track scoring combining CISA KEV, EPSS v5 (raw + percentile), verified exploits, exposure, Pre-KEV momentum, and signal reliability |
| Long lists of per-CVE tickets | `Remediation@1.0` compresses cross-scanner findings into a minimal ranked patch set with verifiable counterfactual risk reduction (`vpp simulate`) |
| Black-box risk numbers | Auditable `score_trace`, CVSS provenance (`NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing`), and SHA-256 hash-chained `RunManifest` |
| Duplicate alerts across Nessus, Trivy, Nuclei | Canonical `aid_v2_` / `fid_v2_` deduplication preserving all raw `finding_evidence` in DuckDB `.vpp.db` |
| Stale risk-acceptance spreadsheets & manual YAML drift | `decisions.yaml` + `vpp diff --fail-on stale-assumption\|pre-kev` plus automated `vpp assets` inventory compilers & drift auditing |
| Hours assembling client/auditor decks | One-command offline HTML & Markdown **Decision Defense Dossiers**, **Executive Roadmaps**, **What-If Simulators**, and **`vpp gui`** |

> **Proven Offline Across 6 Real Scanners (`v2.1.0` Validation Showcase):** In a two-wave offline exercise combining **Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, and Greenbone/OpenVAS** across 5 targets (3 managed + 2 Shadow IT), VulnParse-Pin collapsed **259 raw scanner rows** into **243 deduplicated findings** and **14 minimum-patch actions** — where **2 container rebuilds clear 100% of CISA KEVs** (`4 -> 0`, `54.9%` risk cut), **Top 3 rebuilds eliminate 95.8% of total operational risk** (`232` findings), and `vpp diff --fail-on stale-assumption` caught **2 invalidated deferrals** (`exit 2`). Read the [**Operational Validation Case Study**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md), inspect the [**Executive Validation Report**](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/executive_validation_report.md), or browse all 10 sanitized deliverables in [**`examples/validation-reports/`**](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports).

---

## Four Proof Wedges (Try Each Live with `vpp demo` / `vpp demo --gui`)

### 1. DevSecOps & AppSec — Compress Alert Floods into Ranked Patch Actions & CI Gates

Cut cross-scanner noise down to a minimal, high-leverage patch queue (`Remediation@1.0`) and gate CI builds (`exit 2`) if any deferred CVE enters CISA KEV, spikes in Pre-KEV breakout probability, or violates its waiver assumptions:

```bash
# Scan multi-scanner outputs and compress findings into ranked patch actions
trivy fs . --scanners vuln,misconfig --format sarif --output trivy.sarif
vpp scan trivy.sarif --assets assets.yaml --decisions decisions.yaml \
  --profile bod-26-04 --db .vpp.db --output-dossier out/dossier

# Run counterfactual what-if patch simulation before opening tickets
vpp simulate --db .vpp.db --goal clear-kev --output-html out/remediation_simulator.html

# Gate CI if waivers go stale or a deferred CVE shows Pre-KEV breakout momentum
vpp diff --db .vpp.db --decisions decisions.yaml \
  --fail-on stale-assumption --output-pr-comment out/pr_comment.md
vpp diff --db .vpp.db --decisions decisions.yaml --fail-on pre-kev
```

### 2. AI / IDE & MCP Directories (`vpp mcp`) — Read-Only Policy & Proof Rail for Agents

Place a deterministic, workspace-confined, hash-logged safety rail between vulnerability scanners and autonomous coding or patching agents. `vpp mcp` opens `.vpp.db` read-only by default, pairs with `Remediation@1.0` and `vpp_simulate_remediation` (goals & selectors), and ships the zero-CDN 7-tab SEP-1865 `ui://vpp/workbench.html` interactive UI plus a turn-key [`plugins/vpp-mcp/`](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/plugins/vpp-mcp) bundle:

```bash
# Start read-only MCP server over stdio for IDE / agent hosts (or use vpp demo first)
vpp mcp --db .vpp-demo.db --transport stdio

# Opt-in write tools require --allow-write and log hash-chained ledger events
vpp mcp --db .vpp-demo.db --transport streamable-http --host 127.0.0.1 --port 8765 --allow-write --decisions decisions.yaml
```

### 3. Technical MSPs, vCISOs & Independent Pentesters — Live What-If Simulation, Local GUI & Scalable Inventory

Deliver client-ready answers instead of raw scanner exports. Launch the built-in zero-dependency localhost browser workbench (`vpp gui` or `vpp demo --gui`), share standalone zero-CDN `remediation_simulator.html` and `executive_roadmap.html` files, and automate `assets.yaml` compilation and drift auditing so exposure mapping scales past hundreds of hosts without manual YAML drift:

```bash
# Compile assets.yaml from NetBox, AWS EC2, GCP, Azure, CSV, or Nmap exports & audit drift
vpp assets compile inventory.json --source auto --merge assets.yaml --output assets.yaml
vpp assets audit --db engagement.vpp.db --assets assets.yaml --fail-on shadow

# Simulate a QBR or pentest remediation target and export shareable standalone HTML
vpp simulate --db engagement.vpp.db --goal risk-pct --target-risk-pct 80 \
  --output-md out/qbr_remediation.md --output-html out/remediation_simulator.html
vpp export --db engagement.vpp.db --format simulator-html --output out/remediation_simulator.html
vpp export --db engagement.vpp.db --format roadmap-html --output out/executive_roadmap.html

# Inspect interactively in the built-in browser GUI (works with core install, read-only by default)
vpp gui --db engagement.vpp.db --assets assets.yaml --decisions decisions.yaml
```

### 4. Federal, GRC & Air-Gapped Teams — Zero-Egress BOD 26-04 SSVC & Cryptographic Proof

Run completely air-gapped with CISA BOD 26-04 SSVC (`--profile bod-26-04`), falsifiable waivers (`decisions.yaml`), loud Shadow-IT disclosure (`unmatched_shadow`), and strictly read-only SHA-256 `RunManifest` verification (`vpp verify`):

```bash
# Run offline multi-scanner triage under CISA BOD 26-04 SSVC
vpp scan nessus.xml trivy.sarif nuclei.jsonl --nmap nmap.xml \
  --assets assets.yaml --decisions decisions.yaml --offline --profile bod-26-04 \
  --db enclave.vpp.db --output-dossier out/dossier --output-runmanifest out/runmanifest.json

# Verify manifest digest, output file hashes, and hash-chained ledger strictly read-only
vpp verify out/runmanifest.json
```

Ready-to-copy templates & runnable recipes:
- **GitHub Actions**: [`examples/ci/github-actions-trivy-vpp.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml)
- **GitLab CI**: [`examples/ci/gitlab-ci-trivy-vpp.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml)
- **Configs, Workflows & Deployments**: [`examples/`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md) (`assets.example.yaml`, `decisions.example.yaml`, MSSP / air-gapped / drift-check scripts, Dockerfile / Compose / Kubernetes / systemd)
- **End-to-End Recipes**: [`documentation/docs/Workflow Examples.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md)

---

## Key Capabilities in v2.1.0

- **Zero-Dependency Local Browser GUI (`vpp gui` & `vpp demo --gui`)**: Built-in localhost workbench (`127.0.0.1:8787`, zero Node/Electron/CDN dependencies) sharing the unified 7-tab HTML interface (`Overview`, `What-If Simulator`, `Findings & Trace`, `Assets & Shadow IT`, `Deferrals & Waivers`, `Diff & Drift`, `Exports & Proof`). Read-only by default with strict CSP (`frame-ancestors 'none'`) and 256-bit `X-VPP-CSRF` protection; optional `--allow-write` unlocks audited deferral recording (`GUI_DEFERRAL_RECORDED`) and Shadow-IT rule promotion (`GUI_ASSET_RULE_PROMOTED`).
- **Minimum-Patch-Set Optimizer (`Remediation@1.0`) & What-If Simulator (`vpp simulate`)**: Weighted set-cover optimization grouping findings into ranked `upgrade_package`, `rebuild_image`, `remediate_service`, and `fix_code_location` actions. Supports read-only counterfactual simulations by action ID, top-N, type, target glob, or goal (`clear-kev`, `clear-p1`, `clear-3day`, `clear-pre-kev`, `risk-pct`), exporting QBR Markdown/JSON and standalone zero-CDN `simulator-html` (`vpp export --format simulator-html` and `vpp demo`).
- **Automated `assets.yaml` Inventory Compilers & Drift Audit (`vpp assets`)**: Compile normalized `assets.yaml` rules from `netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, generic `csv`, and `nmap-xml` (`--source auto`, idempotent `--merge` preserving pinned fields, honest `internet_facing: null` private-only defaults), audit coverage drift (`vpp assets audit --fail-on shadow|stale-rules|any`), and bootstrap Shadow-IT stubs (`vpp assets bootstrap`).
- **Agentic MCP Server (`vpp mcp`) & SEP-1865 Workbench**: Read-only-by-default JSON-RPC 2.0 MCP server (`stdio` and hardened `streamable-http` with non-loopback `--auth-token-env` Bearer auth and `Host`/`Origin` DNS-rebinding defense) exposing 7 read-only tools + 3 opt-in `--allow-write` tools (`vpp_propose_deferral` logs hash-chained `MCP_DEFERRAL_PROPOSED` ledger events) alongside the zero-CDN SEP-1865 `ui://vpp/workbench.html` HTML workbench.
- **Explainable Offline ML (`ACI@3.0`), EPSS Velocity & Pre-KEV Breakout Detector (`vpp ml`)**: `< 2 MB` signed distilled core weights (`aci_v3_core`, `pre_kev_v1_core`) verified via SHA-256 / `VP_MODEL_HMAC_KEY` (`ml.mode: off | shadow | active`, defaulting to `shadow` for 100% deterministic `v2.0.x` baseline parity) with top-K attributions in `score_trace["ml_aci"]`, 90-day EPSS velocity (`epss_delta_7d`, `epss_delta_30d`, `epss_slope`), `vpp diff --fail-on pre-kev`, and `RunManifest` `ml_governance` (`model_hashes`) sealing.
- **Persistent 14-Table DuckDB Workspace (`.vpp.db`)**: Columnar DuckDB workspace (`runs`, `assets`, `asset_aliases`, `findings`, `finding_evidence`, `finding_cves`, `enrichment_snapshots`, `aci_signals`, `scores`, `triage_decisions`, `remediation_actions`, `remediation_action_findings`, `diff_events`, `ledger_events`) with POSIX `0o600` creation permissions, symlink rejection, and parameterized paged queries.
- **Hardened Streaming Parsers**:
  - Streaming `lxml.etree.iterparse` XML parsers (`nessus-xml`, `openvas-xml`, `qualys-xml`, `nmap-xml`) with XXE/DTD/Billion-Laughs fail-closed protection (`defusedxml` removed).
  - Streaming **SARIF 2.1.0** parser (chunked UTF-8 C `json.JSONDecoder.raw_decode` streaming + bounded `ijson` sniffing; `sarif-2.1.0` for Trivy, Grype, Semgrep, CodeQL) and line-streaming **Nuclei JSONL** (`nuclei-jsonl`), plus header-indexed Nessus/Qualys CSV (`--allow-large` up to 50 GiB).
- **EPSS v5 + CVSS v2/v3/v4 Provenance**:
  - Parses EPSS v5 `#model_version` / `score_date`, raw probability, and FIRST percentile into HMAC-signed `epss_cache.sqlite3`, with strictly monotonic piecewise scoring breakpoints.
  - Clean-room Apache-2.0 CVSS v2.0 / v3.x / v4.0 base-score calculator (zero LGPL `cvss` runtime dependency) enforcing deterministic precedence: `NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing`.
  - Negation-aware exploit heuristic separation (no KEV/Exploit double-counting; `"not exploitable"` never triggers `"exploitdb"`), GHSA PURL package indexing, and optional offline OSV cache (`osv_cache.sqlite3`).
- **`--profile bod-26-04` (CISA BOD 26-04 / SSVC) & Dual-Track `ACI@2.0` / `ACI@3.0`**: Projects Exposure, Exploitation (`active`, `poc`, `none`), Automatable, Technical Impact, and Signal Reliability into SSVC actions (`Act`, `Attend`, `Track*`, `Track`) and SLA buckets (`3-day + Forensic Triage`, `14-day`, `60-day`, `Fix on Upgrade`), scoring both CVE (`Track A`) and non-CVE exposure/weakness (`Track B`) weighted by `detection_mode` (`credentialed_host` / `active_dast` `1.0`, `sca_container` `0.90`, `uncredentialed_banner` `0.85`, `static_sast` `0.55` with P1-cap guardrail).
- **`vpp diff` & `decisions.yaml` Stale-Assumption Alerts**: Scan-over-scan `DiffEngine` tracking new high-risk findings, threat-intel escalations, verified remediations, shadow-asset deltas, and invalidated deferrals/acceptances (`--fail-on p1|p2|kev|pre-kev|stale-assumption|none`, exit code `2`).
- **Decision Defense Dossiers, Roadmaps & Optional Textual TUI (`vpp ui`)**: Self-contained offline Jinja2 HTML & Markdown reports (`autoescape`, `md_escape`, zero external CDNs, custom `--template-dir`) alongside the optional `vulnparse-pin[ui]` terminal explorer (`1–4`, `t`, `k`, `b`, `u`, `a`, `d`, `e`/`E`, `f`).

---

## Honest Reachability Boundary

VulnParse-Pin provides **Network & Operational Reachability**, combining:
- **`Nmap` open ports** (`NmapAdapterPass` port reconciliation onto canonical assets)
- **Declarative `assets.yaml` exposure** (internet-facing flags, CIDR/glob/alias rules, and unmatched Shadow Asset disclosure)
- **Attack Capability Inference (`ACI@2.0` / `ACI@3.0`)** (capability/chain rules + explainable offline ML attributions and active DAST vs. static SAST Signal Reliability weighting)
- **Planned `v2.2` VEX ingestion** (OpenVEX / CycloneDX VEX status and justification provenance)

VulnParse-Pin **does NOT** perform AST source-code call-graph reachability analysis or eBPF kernel/runtime execution tracing.

---

## v2.0 DuckDB Scale Benchmarks (Historical Baseline)

This section records the historical **`v2.0` baseline** across the four core scoring and triage stages (`iter_batches()` → `ingest_normalized_batches()` → `populate_enrichment_snapshots()` → `run_v2_duckdb_pipeline()` → `query_findings_page()` + `get_run_summary_counts()`). **`v2.1.0`** builds on this DuckDB engine by adding `Remediation@1.0` minimum-patch optimization and `ACI@3.0` explainable offline ML scoring.

VulnParse-Pin includes a reproducible multi-scanner scale benchmark harness in [`benchmarks/bench_scale.py`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/benchmarks/bench_scale.py) covering mixed Nessus XML, Trivy SARIF 2.1.0, Nuclei JSONL, Semgrep SAST SARIF, Nmap XML, `assets.yaml`, and offline EPSS v5 / KEV / NVD / Exploit-DB snapshots across those core stages:

```bash
python benchmarks/bench_scale.py --findings 500000 --findings 700000 --json-out bench_v2_results.json
```

> **Measured on `2026-11-24T14:34:55Z`:** Python `3.12.3`, `Linux-6.18.58.1-microsoft-standard-WSL2-x86_64-with-glibc2.39` (`32` CPUs), `--profile bod-26-04`, `batch_size=10000`. See [`documentation/docs/Benchmarks.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Benchmarks.md) for historical `v1.x` baselines.

| Raw Findings | Unique Findings | Assets (Shadow) | Parse+Ingest (s) | Enrich (s) | Pipeline DAG (s) | UI+Summary (s) | Total (s) | Throughput (raw/s) | Peak RSS (MiB) | `.vpp.db` (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 500,000 | 335,758 | 1,170 (178) | 39.215 | 8.572 | 38.705 | 0.8695 | 87.362 | 5,723.3 | 2364.70 | 278.76 |
| 700,000 | 420,846 | 1,170 (178) | 162.117 | 6.631 | 41.830 | 0.9523 | 211.531 | 3,309.2 | 2633.21 | 351.26 |

---

## Installation

### Homebrew (macOS & Linux)

```bash
brew install qt-ashley/tap-vpp/vulnparse-pin
```

Installs from [`QT-Ashley/homebrew-tap-vpp`](https://github.com/QT-Ashley/homebrew-tap-vpp) using CI-built precompiled bottles (`arm64_sequoia`, `x86_64_linux`, `arm64_linux`) hosted on [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases). Depends on `python@3.12` and bundles the interactive Textual TUI (`[ui]`), `vpp.1`/`vulnparse-pin.1` man pages, and `bash`/`zsh`/`fish` shell completions.

### Debian, Ubuntu & Kali (Signed APT Repo & `.deb`)

```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkg.vulnparse-pin.com/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/vulnparse-pin.gpg
echo "deb [signed-by=/usr/share/keyrings/vulnparse-pin.gpg] https://pkg.vulnparse-pin.com/apt stable main" | sudo tee /etc/apt/sources.list.d/vulnparse-pin.list > /dev/null
sudo apt-get update && sudo apt-get install -y vulnparse-pin
```

Installs the universal `.deb` (`amd64` and `arm64`) with bundled relocatable CPython `3.12.16` and `[ui]` (`textual`) under `/opt/vulnparse-pin`, `/usr/bin/vpp` and `/usr/bin/vulnparse-pin` wrappers, man pages, and `bash`/`zsh`/`fish` completions—no system Python required.

### RHEL, Rocky, AlmaLinux & Fedora (Signed DNF/RPM Repo & `.rpm`)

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

Installs the matching self-contained universal `.rpm` (`x86_64` and `aarch64`) with bundled CPython `3.12.16` + `[ui]`, man pages, and shell completions. Direct `.deb` and `.rpm` packages (with `SHA256SUMS.asc` GPG signatures and GitHub SLSA attestations) are also attached to [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases) for air-gapped hosts.

### Isolated CLI Install (`pipx`, Recommended for Python Environments)

```bash
# Full CLI + interactive Textual TUI + MCP server
pipx install "vulnparse-pin[ui,mcp]"

# Minimal core CLI (includes built-in browser `vpp gui`, `vpp mcp`, `vpp assets`, `vpp simulate` & distilled ML)
pipx install vulnparse-pin
```

### Virtual Environment (`pip`)

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install "vulnparse-pin[ui,mcp,ml]"
```

### Portable Container (`ghcr.io` & Local Source Build)

```bash
# Run multi-arch non-root OCI image (Linux amd64/arm64, --read-only compatible)
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --tmpfs /tmp:rw,noexec,nosuid -v "$PWD:/work" -v "vpp-cache:/cache" \
  ghcr.io/qt-ashley/vulnparse-pin:2.1.0 demo --no-ui --output-dir /work/vpp_demo_output

# Or build directly from this repository checkout
docker build -t vulnparse-pin:2.1.0 .
```

### From Source (Development & Benchmarks)

```bash
git clone https://github.com/QT-Ashley/VulnParse-Pin.git
cd VulnParse-Pin
pip install -e ".[dev,ui,mcp,ml]"
```

Both `vpp` and `vulnparse-pin` entrypoints (plus `python -m vulnparse_pin`) are installed. Legacy flags (`vpp -f scan.nessus`, `vpp --demo`, `vpp --verify-runmanifest ...`) remain supported via a transparent compatibility shim.

See [`documentation/docs/Installation.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Installation.md), [`documentation/docs/Deployment%20Options.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md), and [`documentation/docs/Getting%20Started%20In%205%20Minutes.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md) for full options (including signed `.deb`/`.rpm` offline verification, Homebrew, `pipx`/`uv tool`, Docker/Compose, Kubernetes `CronJob`, `systemd`, and air-gapped wheelhouses).

---

## Feedback, Contributions & Roadmap

- Contributor workflow and guidelines: [`CONTRIBUTING.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CONTRIBUTING.md)
- Security vulnerability reporting policy: [`SECURITY.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/SECURITY.md)
- Product roadmap (`v2.1.0` shipped & `v2.2`–`v2.3` plans): [`ROADMAP.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/ROADMAP.md)
- Release history & upgrade notes: [`CHANGELOG.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CHANGELOG.md)

---

## Documentation

- [Docs Index](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/index.md)
- [Operational Validation Case Study (6-Scanner Offline Lab)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operational_Validation_Case_Study.md)
- [Sanitized Validation Reports (`examples/validation-reports/`)](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/examples/validation-reports) ([Executive Validation Report](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/validation-reports/executive_validation_report.md))
- [Overview](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Overview.md)
- [Getting Started In 5 Minutes](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Getting%20Started%20In%205%20Minutes.md)
- [Operator Tutorial](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Operator%20Tutorial.md)
- [Usage Guide](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Usage.md)
- [Workflow Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Workflow%20Examples.md)
- [Deployment Options](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Deployment%20Options.md)
- [Runnable Examples](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md)
- [Upgrade and Migration](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Upgrade%20and%20Migration.md)
- [Output Interpretation](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Output%20Interpretation.md)
- [Architecture](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Architecture.md)
- [Pipeline System](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Pipeline%20System.md)
- [Scoring and Prioritization Deep Dive](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Scoring%20and%20Prioritization%20Deep%20Dive.md)
- [Attack Capability Inference (ACI)](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ACI%20Feature%20Explanation.md)
- [ML Calibration and Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/ML%20Calibration%20and%20Benchmarks.md)
- [ADR-0003: Agentic MCP Server & SEP-1865 UI](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0003-mcp-agentic-seam.md)
- [ADR-0004: Explainable Offline ML Seam](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/adr/ADR-0004-explainable-offline-ml.md)
- [MCP Plugin Bundle (`plugins/vpp-mcp`)](https://github.com/QT-Ashley/VulnParse-Pin/tree/main/plugins/vpp-mcp)
- [RunManifest Overview](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/RunManifest.md)
- [Security Features](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Security%20Features.md)
- [Benchmarks](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Benchmarks.md)
- [Licensing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md)

---

## License

Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0** (`Apache-2.0`). See [`LICENSE`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/LICENSE) and [`NOTICE`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/NOTICE) for complete terms and third-party attributions.

- `v2.0.0+`: `Apache-2.0` — permissive for internal security operations, MSSP/consulting engagements, CI/CD gates, commercial embedding, and hosted services.
- `v1.0.0–v1.2.2`: `AGPL-3.0-or-later` — historical releases remain under their original license.

For full licensing details and disclaimers, see [`documentation/docs/Licensing.md`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/documentation/docs/Licensing.md).

## Disclaimers

VulnParse-Pin is provided *"as is"*, without warranties or conditions of any kind, as described in Sections 7 and 8 of the Apache License, Version 2.0. VulnParse-Pin assists with vulnerability intelligence and triage prioritization and should be used alongside validation and authorized security operations; users are responsible for verifying external scanner outputs, threat-intelligence feed terms, and remediation actions.
