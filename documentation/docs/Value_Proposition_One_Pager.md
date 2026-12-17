# VulnParse-Pin Value Proposition: One-Pager

## The Problem

**Static CVSS-only vulnerability management creates noise without defensible context:**

- Scanners flood teams with uncontextualized Critical/High CVSS counts while missing low-CVSS vulnerabilities that are actively exploited in CISA KEV or accelerating toward KEV.
- Multi-scanner pipelines (Nessus/OpenVAS + Trivy SARIF + Nuclei + Semgrep SAST) emit overlapping and non-CVE findings with no unified reliability weighting or patch-action compression.
- Manual `assets.yaml` rules drift behind cloud and network changes, and `60-day` deferrals go stale silently when a CVE enters KEV, EPSS spikes, or an asset becomes internet-facing.
- Autonomous coding agents, clients, and auditors demand deterministic, read-only-verified proof—not raw spreadsheets.

## The Solution: VulnParse-Pin v2.2.0 (`Apache-2.0`)

**Offline-first vulnerability triage, automated BOD 26-04 3-day forensic collection, closed-loop handoff verification, native VEX & OCSF cloud correlation, zero-server GitOps, and audit defense backed by a 17-table DuckDB workspace (`.vpp.db`):**

- **Dual-Track Risk, Extended Intel, `ACI@3.0`, Pre-KEV & `TriageArchetype@1.0` (`Scoring@3.0` + `vpp ml`):**
  - **Track A (`cve_threat`):** Authoritative CVSS v2/v3/v4 (`NVD > CNA > GHSA > OSV > Scanner-Supplied`), EPSS v5 piecewise probability + FIRST percentile + 90-day EPSS velocity (`epss_delta_7d`, `epss_delta_30d`, `epss_slope`), Pre-KEV breakout scoring and playbook routing (`aci_v3_core`, `pre_kev_v1_core`, and `triage_archetype_v1_core` signed `< 2 MB` models), non-double-counted CISA KEV + verified exploits, bounded **VulnCheck KEV++ (`+1.5`) / ENISA EUVD (`+1.0`)** supplemental overlays (`default` profile only; `0.0` in `bod-26-04`), and `assets.yaml`/`assets.d/` exposure.
  - **Track B (`exposure_weakness`):** Non-CVE Nuclei/OCSF/SAST/misconfiguration scoring with `ACI@2.0` / `ACI@3.0` capability & chain inference, weighted by `detection_mode` `signal_reliability` (`1.0` active DAST/credentialed, `0.90` SCA, `0.85` banner/`cloud_cspm`, `0.80` network, `0.55` SAST + P1-cap guardrail).
- **Minimum-Patch-Set Optimizer, What-If Simulator & `RemediationHandoff@1.0` (`Remediation@1.0` + `vpp simulate`):** Groups active findings into ranked `upgrade_package`, `rebuild_image`, `remediate_service`, and `fix_code_location` actions so teams can simulate counterfactual risk reduction (`--goal clear-kev|clear-p1|clear-3day|clear-pre-kev|risk-pct`), seal signed `RemediationHandoff@1.0` / `Agent-PR` bundles (`--format handoff-json|agent-pr-bundle`), and export zero-CDN `remediation_simulator.html` (`--format simulator-html`) or QBR Markdown/JSON reports.
- **Automated Inventory, CMDB Compilers & Zero-Server GitOps (`vpp assets` + `assets.d/` / `decisions.d/`):** Compiles NetBox JSON/CSV, AWS EC2, GCP Compute, Azure VM, ServiceNow (`servicenow-json`), Qualys Asset (`qualys-asset-xml`, `qualys-asset-json`), CrowdStrike (`crowdstrike-hosts-json`), generic CSV, and Nmap XML into validated `assets.yaml` rules (`--merge` preserves pinned overrides; private-only assets stay honestly `internet_facing: null`), supports `assets.d/` and `decisions.d/` GitOps overlays with zero-DB-write PR fragments (`vpp defer --fragment-dir`), audits Shadow IT / stale rules (`--fail-on none|shadow|stale-rules|any`), and bootstraps shadow stubs.
- **SSVC, BOD 26-04 3-Day Forensic Triage & Fail-Closed VEX Governance (`Triage@2.0` + `vpp triage`):** Built-in `default` and `--profile bod-26-04` SSVC trees (`Act`, `Attend`, `Track*`, `Track`) mapping directly to `3-day + Forensic Triage`, `14-day`, `60-day`, and `Fix on Upgrade` SLAs; automated `vpp triage plan|pack|verify` with `7` CISA 6-step `TriagePlaybook@1.0` playbooks and `CLEAN_NO_IOC_DETECTED` DB-backed 3-day waiver gating; plus native **OpenVEX v0.2.0 / CycloneDX 1.5/1.6** `--vex` evaluation (`VEX_CONFLICT_OVERRIDE` whenever CISA KEV, `BOD 26-04` P1, or `active_dast` contradicts a `not_affected` claim).
- **Scan-over-Scan Drift, Closed-Loop Proof & CI Gates (`vpp diff`):** Detects new high-risk issues, threat-intel escalations, Pre-KEV breakouts, verified remediations, shadow assets, unverified 3-day triage, and invalidated deferrals, and verifies `RemediationHandoff@1.0` contracts on re-scan (`--verify-handoff`, returning `VERIFIED_CLOSED`, `PARTIALLY_CLOSED`, `UNRESOLVED`, or `REGRESSED_OR_NEW_EXPOSURE`; `--fail-on p1|p2|kev|pre-kev|stale-assumption|handoff-unverified|triage-unverified|none`, exit `2`).
- **Zero-Dependency Local GUI (`vpp gui`), Scoped Agentic MCP (`vpp mcp`) & Audit Proof (`vpp verify`):** Ships a core-install 8-tab localhost browser workbench (`vpp gui` / `vpp demo --gui` with **8. Forensic Triage**, Overview 3-Day Readiness card, live Copy CLI bar, safe Markdown/script inspector, `Sec-Fetch-Site`, `X-VPP-CSRF`, OCC `409 Conflict`, Handoff Builder, and Shadow-IT Quick-Tag), scoped read-only-by-default MCP server (`vpp mcp` with `13` tools: `8` read + `5` write, `6` `--mcp-scopes` including `triage`, `--allowed-host`, `prompt_sanitization.py`, `ui://vpp/workbench.html`), optional Textual TUI (`vpp ui`), self-contained HTML/Markdown **Decision Defense Dossiers** and **Executive Roadmaps**, and strictly read-only **`vpp verify`** over hash-chained **RunManifest v2** (`vex_sha256`) and `TriageEvidenceManifest@1.0` bundles.

## Four Proof Wedges

1. **DevSecOps / AppSec:** Compress overlapping multi-scanner and OCSF cloud alerts into minimal ranked patch actions (`Remediation@1.0`, `vpp simulate`) and gate CI on `vpp diff --fail-on stale-assumption`, `--fail-on pre-kev`, or `--verify-handoff --fail-on handoff-unverified`.
2. **AI / IDE & MCP Directories (`vpp mcp`):** Provide a scoped, read-only-by-default, workspace-confined, hash-logged safety rail between vulnerability scanners and autonomous coding/patching agents (`vpp mcp`, `--mcp-scopes`, `vpp_create_handoff`, `vpp_simulate_remediation`, `ui://vpp/workbench.html`).
3. **Technical MSPs, vCISOs & Pentesters:** Deliver live counterfactual what-if patch simulations (`vpp simulate`), standalone `remediation_simulator.html`, Executive Roadmaps, the zero-dependency `vpp gui` browser workbench, and automated `assets.yaml` / CMDB inventory compilation and drift auditing (`vpp assets`).
4. **Federal, GRC & Air-Gapped Teams:** Run zero-egress CISA BOD 26-04 SSVC triage (`--profile bod-26-04`), fail-closed VEX governance (`--vex`), falsifiable waivers (`decisions.yaml` / `decisions.d/`), Shadow-IT disclosure, and cryptographic `RunManifest` verification (`vpp verify`).

## Verified Evidence (4-Layer Accuracy, Multi-Scanner Scale + Historical Baselines)

- **`v2.2.0` Temporal Accuracy & `1,000,000`-Finding Lifecycle (`Accuracy and Validation Benchmarks.md`):**
  - **Layer 1 (`cutoff_year=2025`):** **`46.03%` alert-volume reduction at 80% recall** vs. `CVSS >= 7.0` (`197` vs. `365` alerts on `534` unseen `2025–2026` CVEs, `roc_auc: 1.0`, `pr_auc: 1.0`, `ECE 0.037274`).
  - **Layer 3 (`benchmarks/bench_scale.py --lifecycle` on 32 GB Linux):** Full Wave 1 + `0 B` WAL checkpoint + `RemediationHandoff@1.0` + read-only query + two-phase Dossier render + Wave 2 `VERIFIED_CLOSED` proof across **`1,000,000` raw findings** (`560,706` unique) at `12,280.70 MiB` Peak RSS (`723.26 MiB` `.vpp.db`).
- **Historical `v2.0` Engine Scale (`benchmarks/bench_scale.py`, `bod-26-04`, cold cache):**
  - **`500,000` raw findings** across Nessus + Trivy + Nuclei + Semgrep + Nmap deduplicated (`56,327` merged) into `335,758` canonical rows, isolating `107,669` `P1` and `11,601` KEV-matched findings in `87.362s` (`5,723.3 raw/s`) with **`0.8695s`** UI + summary query time.
  - **`700,000` raw findings** deduplicated (`102,225` merged) into `420,846` canonical rows (`139,501` `P1`, `14,423` KEV) in `211.531s` with **`0.9523s`** UI + summary query time.
- **Historical v1.x Alert-Fatigue Baseline (`Lab_test_scaled_5k.nessus`, `v1.0.1`, March 26, 2026):** On a 5,000-finding Nessus dataset, legacy v1 scoring reduced Critical/High alert volume by **`94.2%`** (`1,250` CVSS Critical/High → `72` prioritized findings) while surfacing 100% of the `47` public-exploit and `10` CISA KEV findings (including `CVE-2020-10148` at CVSS `3.7`).

*(See [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md), [Benchmarks](Benchmarks.md), and [Value Proof Analysis](Value_Proof_Analysis.md) for full methodology and stage timings.)*

## Honest Boundary: Network & Operational Reachability

VulnParse-Pin evaluates **asset-context exposure** (`assets.yaml` / `assets.d/` `internet_facing` + Nmap open-port verification), **fail-closed VEX posture** (`--vex`), and **`detection_mode` reliability** (`cloud_cspm: 0.85`)—not static AST source-code call-graph reachability or runtime eBPF kernel tracing. Compensating controls are explicitly documented and continuously re-evaluated in `decisions.yaml` / `decisions.d/`.

## Quick Start (`vpp` 14-Subcommand CLI)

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
