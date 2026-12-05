# VulnParse-Pin Value Proposition: One-Pager

## The Problem

**Static CVSS-only vulnerability management creates noise without defensible context:**

- Scanners flood teams with uncontextualized Critical/High CVSS counts while missing low-CVSS vulnerabilities that are actively exploited in CISA KEV or accelerating toward KEV.
- Multi-scanner pipelines (Nessus/OpenVAS + Trivy SARIF + Nuclei + Semgrep SAST) emit overlapping and non-CVE findings with no unified reliability weighting or patch-action compression.
- Manual `assets.yaml` rules drift behind cloud and network changes, and `60-day` deferrals go stale silently when a CVE enters KEV, EPSS spikes, or an asset becomes internet-facing.
- Autonomous coding agents, clients, and auditors demand deterministic, read-only-verified proof—not raw spreadsheets.

## The Solution: VulnParse-Pin v2.1.0 (`Apache-2.0`)

**Offline-first vulnerability triage, patch simulation, inventory drift auditing, and audit defense backed by a 14-table DuckDB workspace (`.vpp.db`):**

- **Dual-Track Risk, `ACI@3.0` & Pre-KEV Breakout Detection (`Scoring@3.0` + `vpp ml`):**
  - **Track A (`cve_threat`):** Authoritative CVSS v2/v3/v4 (`NVD > CNA > GHSA > OSV > Scanner-Supplied`), EPSS v5 piecewise probability + FIRST percentile + 90-day EPSS velocity (`epss_delta_7d`, `epss_delta_30d`, `epss_slope`), Pre-KEV breakout scoring (`aci_v3_core` / `pre_kev_v1_core` signed `< 2 MB` models), non-double-counted CISA KEV + verified exploits, and `assets.yaml` exposure.
  - **Track B (`exposure_weakness`):** Non-CVE Nuclei/SAST/misconfiguration scoring with `ACI@2.0` / `ACI@3.0` capability & chain inference, weighted by `detection_mode` `signal_reliability` (`1.0` active DAST/credentialed, `0.90` SCA, `0.85` banner, `0.55` SAST + P1-cap guardrail).
- **Minimum-Patch-Set Optimizer & What-If Simulator (`Remediation@1.0` + `vpp simulate`):** Groups active findings into ranked `upgrade_package`, `rebuild_image`, `remediate_service`, and `fix_code_location` actions so teams can simulate counterfactual risk reduction (`--goal clear-kev|clear-p1|clear-3day|clear-pre-kev|risk-pct`) and share zero-CDN `remediation_simulator.html` (`--format simulator-html`) or QBR Markdown/JSON reports.
- **Automated `assets.yaml` Compilers & Drift Audit (`vpp assets`):** Compiles NetBox JSON/CSV, AWS EC2, GCP Compute, Azure VM, generic CSV, and Nmap XML into validated `assets.yaml` rules (`--merge` preserves pinned overrides; private-only assets stay honestly `internet_facing: null`), audits Shadow IT / stale rules (`--fail-on none|shadow|stale-rules|any`), and bootstraps shadow stubs.
- **SSVC & BOD 26-04 Decision Profiles (`Triage@2.0`):** Built-in `default` and `--profile bod-26-04` SSVC trees (`Act`, `Attend`, `Track*`, `Track`) mapping directly to `3-day + Forensic Triage`, `14-day`, `60-day`, and `Fix on Upgrade` SLAs.
- **Scan-over-Scan Drift & Stale-Assumption CI Gates (`vpp diff`):** Detects new high-risk issues, threat-intel escalations, Pre-KEV breakouts, verified remediations, shadow assets, and invalidated deferrals (`--fail-on p1|p2|kev|pre-kev|stale-assumption|none`, exit `2`).
- **Zero-Dependency Local GUI (`vpp gui`), Agentic MCP (`vpp mcp`) & Audit Proof (`vpp verify`):** Ships a core-install 7-tab localhost browser workbench (`vpp gui` / `vpp demo --gui`), read-only-by-default MCP server (`vpp mcp` + `ui://vpp/workbench.html` + `vpp_simulate_remediation`), optional Textual TUI (`vpp ui`), self-contained HTML/Markdown **Decision Defense Dossiers** and **Executive Roadmaps**, and strictly read-only **`vpp verify`** over hash-chained **RunManifest v2** bundles.

## Four Proof Wedges

1. **DevSecOps / AppSec:** Compress overlapping multi-scanner alerts into minimal ranked patch actions (`Remediation@1.0`, `vpp simulate`) and gate CI on `vpp diff --fail-on stale-assumption` or `--fail-on pre-kev`.
2. **AI / IDE & MCP Directories (`vpp mcp`):** Provide a read-only-by-default, workspace-confined, hash-logged safety rail between vulnerability scanners and autonomous coding/patching agents (`vpp mcp`, `vpp_simulate_remediation`, `ui://vpp/workbench.html`).
3. **Technical MSPs, vCISOs & Pentesters:** Deliver live counterfactual what-if patch simulations (`vpp simulate`), standalone `remediation_simulator.html`, Executive Roadmaps, the zero-dependency `vpp gui` browser workbench, and automated `assets.yaml` inventory compilation/drift auditing (`vpp assets`).
4. **Federal, GRC & Air-Gapped Teams:** Run zero-egress CISA BOD 26-04 SSVC triage (`--profile bod-26-04`), falsifiable waivers (`decisions.yaml`), Shadow-IT disclosure, and cryptographic `RunManifest` verification (`vpp verify`).

## Verified Evidence (Multi-Scanner Scale + Historical Baseline)

- **Verified v2.0 Engine Scale (`benchmarks/bench_scale.py`, `bod-26-04`, cold cache):**
  - **`500,000` raw findings** across Nessus + Trivy + Nuclei + Semgrep + Nmap deduplicated (`56,327` merged) into `335,758` canonical rows, isolating `107,669` `P1` and `11,601` KEV-matched findings in `87.362s` (`5,723.3 raw/s`) with **`0.8695s`** UI + summary query time.
  - **`700,000` raw findings** deduplicated (`102,225` merged) into `420,846` canonical rows (`139,501` `P1`, `14,423` KEV) in `211.531s` with **`0.9523s`** UI + summary query time.
- **Historical v1.x Alert-Fatigue Baseline (`Lab_test_scaled_5k.nessus`, `v1.0.1`, March 26, 2026):** On a 5,000-finding Nessus dataset, legacy v1 scoring reduced Critical/High alert volume by **`94.2%`** (`1,250` CVSS Critical/High → `72` prioritized findings) while surfacing 100% of the `47` public-exploit and `10` CISA KEV findings (including `CVE-2020-10148` at CVSS `3.7`).

*(See [Benchmarks](Benchmarks.md) and [Value Proof Analysis](Value_Proof_Analysis.md) for full methodology and stage timings.)*

## Honest Boundary: Network & Operational Reachability

VulnParse-Pin evaluates **asset-context exposure** (`assets.yaml` `internet_facing` + Nmap open-port verification) and **`detection_mode` reliability**—not live L3–L7 firewall/WAF packet reachability or runtime eBPF call paths. Compensating controls are explicitly documented and continuously re-evaluated in `decisions.yaml`.

## Quick Start (`vpp` 13-Subcommand CLI)

```bash
# 1. Run the 100% offline multi-scanner demo in the built-in browser GUI (or omit --gui for TUI)
vpp demo --gui --profile bod-26-04

# 2. Compile assets.yaml from cloud/CMDB/Nmap exports and audit coverage drift
vpp assets compile inventory.json --source auto --merge assets.yaml --output assets.yaml
vpp assets audit --db workspace.vpp.db --assets assets.yaml --fail-on shadow

# 3. Scan multi-scanner inputs into DuckDB and export the full artifact bundle
vpp scan scan.nessus trivy.sarif nuclei.jsonl --assets assets.yaml --decisions decisions.yaml \
  --profile bod-26-04 --db workspace.vpp.db --output-all out/release

# 4. Run counterfactual patch simulation and export standalone simulator HTML
vpp simulate --db workspace.vpp.db --goal clear-kev --output-html out/remediation_simulator.html
vpp export --db workspace.vpp.db --format simulator-html --output out/remediation_simulator.html

# 5. Gate CI on stale assumptions or Pre-KEV momentum, inspect via GUI/MCP, or verify read-only
vpp diff --db workspace.vpp.db run_prev run_curr --fail-on stale-assumption --output-pr-comment pr.md
vpp gui --db workspace.vpp.db
vpp mcp --db workspace.vpp.db --transport stdio
vpp verify out/release_runmanifest.json
```

## Related Docs

- [Value Proof Analysis](Value_Proof_Analysis.md)
- [CVSS vs VulnParse Scoring Comparison](CVSS_vs_VulnParse_Scoring_Comparison.md)
- [Benchmarks](Benchmarks.md)
- [Getting Started In 5 Minutes](Getting%20Started%20In%205%20Minutes.md)
