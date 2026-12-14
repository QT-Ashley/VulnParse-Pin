# Getting Started In 5 Minutes

This guide gets you from zero to a persisted `.vpp.db` workspace, an audit-ready Decision Defense Dossier, an Executive Client Roadmap, an interactive Remediation Simulator, a browser or terminal workbench, and a verified `RunManifest` in VulnParse-Pin **v2.2.0** (`Apache-2.0`).

> [!TIP]
> **Pick Your 5-Minute Role Profile:** Want a tailored copy-paste workflow for your exact job function? Jump straight to:
>
> - [Solo SysAdmin & Power Users](Quickstart%20-%20Solo%20SysAdmin%20and%20Power%20Users.md) — Single-workstation multi-scanner fusion, shortest patch shortlist, local browser GUI, and guarded waivers
> - [MSP & Pentester](Quickstart%20-%20MSP%20and%20Pentester.md) — Per-client `.vpp.db` isolation, Shadow-IT audit, zero-CDN QBR deliverables, and retest verification
> - [DevSecOps, CI & SRE](Quickstart%20-%20DevSecOps%20CI%20and%20SRE.md) — GitOps `assets.d/` & `decisions.d/`, VEX governance, prompt-sanitized PR handoffs, scoped `vpp mcp`, and CI gates
> - [FCEB Operators](Quickstart%20-%20FCEB%20Operators.md) — Air-gapped `--profile bod-26-04`, pre-patch 3-day forensic triage kits, HMAC-sealed evidence bundles, and waiver gates

## 1) Install

The core install already includes the **zero-dependency browser workbench (`vpp gui`)**, offline ML inference (`ACI@3.0`, `Pre-KEV`, and `triage_archetype@1.0` / `triage_archetype_v1_core`), `Remediation@1.0`, CISA BOD 26-04 3-day forensic triage (`vpp triage`), and the stdlib MCP server (`vpp mcp`). Install with optional `[ui]` only if you also want the Textual terminal UI (`vpp ui`):

```bash
pipx install "vulnparse-pin[ui]"
```

For headless CI/automation or browser-GUI-only workstations (without Textual `[ui]`):

```bash
pipx install vulnparse-pin
```

Or using `uv` / source editable install:

```bash
uv tool install "vulnparse-pin[ui]"
# Or from a local checkout:
pip install -e ".[ui]"
```

Verify the `vpp` CLI is ready:

```bash
vpp --version
vpp --help
```

See [Installation](Installation.md) for environment variables, virtual environments, and [Deployment Options](Deployment%20Options.md) for Docker, Kubernetes, and systemd setups.

## 2) Run the 2-Second Offline Demo (`vpp demo`)

Experience the full v2.2.0 pipeline 100% offline using the bundled multi-scanner demo pack (Nessus XML + Trivy SARIF + Nuclei JSONL + Semgrep SARIF + Nmap XML + `assets.yaml` + `decisions.yaml` + miniature threat-intel snapshot):

```bash
# Opens the Textual terminal UI (if [ui] is installed)
vpp demo

# Or launch the built-in browser GUI workbench (works on core install)
vpp demo --gui
```

In headless shells or CI (skipping any interactive UI launch; `--gui` cannot be combined with `--no-ui`):

```bash
vpp demo --no-ui
```

`vpp demo` automatically creates:

- `.vpp-demo.db`: DuckDB workspace containing both `demo-baseline` and `demo-current` runs
- `vpp_demo_output/dossier.html` and `vpp_demo_output/dossier.md`: Decision Defense Dossier
- `vpp_demo_output/executive_roadmap.html`: Executive Client Roadmap
- `vpp_demo_output/remediation_simulator.html`: Self-contained offline What-If Remediation Simulator
- `vpp_demo_output/runmanifest.json`: Cryptographically digest-sealed `RunManifest` with hash-chained decision ledger

> [!NOTE]
> Single-pass `vpp demo` and `vpp scan --output-dossier ... --output-runmanifest ...` write `dossier.html` before `RunManifest` computes `output_hashes` (preventing a circular SHA-256 self-hash), so inline dossiers display `Pending post-export RunManifest seal (see runmanifest.json)`. To embed the sealed `sha256:...` digest directly inside `dossier.html`, re-export from `.vpp.db` / `.vpp-demo.db` after the scan:
>
> ```bash
> vpp export --db .vpp.db --format dossier-html -o out/dossier.html
> ```

## 3) Run Your First Scan (`vpp scan`)

Point `vpp scan` at one or more scanner reports (Nessus `.nessus`/`.xml`/`.csv`, OpenVAS `.xml`, Qualys `.xml`/`.csv`, SARIF 2.1.0 `.sarif`/`.json`, Nuclei `.jsonl`, or OCSF Security/Compliance Findings `.json`/`.jsonl`/`.gz`) plus optional Nmap context, asset inventory (`assets.yaml` or a GitOps `assets.d/` directory), triage decisions (`decisions.yaml` or `decisions.d/`), and offline VEX statements (`--vex`):

```bash
vpp scan scan.nessus trivy.sarif \
  --nmap nmap.xml \
  --assets assets.yaml \
  --decisions decisions.yaml \
  --vex app.openvex.json \
  --profile bod-26-04 \
  --output-dossier out/dossier \
  --output-md out/executive_roadmap.md \
  --output-runmanifest out/runmanifest.json
```

To generate the complete artifact bundle (JSON, CSV, Executive Roadmap MD, Technical/Dossier MD, Decision Defense Dossier HTML/MD, and `RunManifest`) in one command:

```bash
vpp scan scan.nessus --output-all out/triage_report
```

This writes `.vpp.db` (owner-only `0o600` POSIX permissions) alongside `out/triage_report.json`, `out/triage_report.csv`, `out/triage_report_summary.md`, `out/triage_report_technical.md`, `out/triage_report_dossier.md`, `out/triage_report_dossier.html`, and `out/triage_report_runmanifest.json`. CSV output is formula-injection sanitized by default.

> [!TIP]
> Running in an air-gapped or restricted network environment? Add `--offline` (after syncing local caches with `vpp intel sync`), or add `--portable` when `$HOME` / `XDG_DATA_HOME` is read-only. See [Workflow Examples](Workflow%20Examples.md) for copy-pasteable MSSP, air-gapped, and scheduled drift scripts.

## 4) Triage Interactively (`vpp gui` or `vpp ui`)

Launch the built-in **browser GUI workbench** (`127.0.0.1:8787`, read-only by default — works with the core install, no `[ui]` extra required):

```bash
# Add --decisions decisions.yaml once you have a decisions file (read-only mode requires it to exist)
vpp gui --db .vpp.db
```

Or launch the **Textual terminal TUI** (`vpp ui`, requires `[ui]` extra) over your `.vpp.db` workspace:

```bash
# Add --decisions decisions.yaml once you have a decisions file
vpp ui --db .vpp.db
```

Key TUI shortcuts (`vpp ui`):

| Key | Action |
| --- | --- |
| `1` / `2` / `3` / `4` | Filter findings to priority tier `P1` / `P2` / `P3` / `P4` (auto-switches back to **Findings** if on **Diff**) |
| `0` | Clear all active filters (auto-switches back to **Findings** if on **Diff**) |
| `t` | Cycle scoring track (`cve_threat` / `exposure_weakness` / all; auto-switches to **Findings**) |
| `k` | Toggle CISA KEV filter (auto-switches to **Findings**) |
| `u` | Toggle unmatched shadow assets filter (auto-switches to **Findings**) |
| `b` | Toggle Pre-KEV breakout watchlist filter (auto-switches to **Findings**) |
| `a` | Toggle `Remediation@1.0` Remediation Plan panel & counterfactual selection |
| `/` | Focus search box (`Esc` returns to findings table) |
| `i` | Toggle focus between findings table and inspector pane (`Up`/`Down`/`PageDown` to scroll; `Esc` returns to table) |
| `[` / `]` | Previous / next page |
| `r` | Cycle across runs stored in `.vpp.db` |
| `d` | Switch to **Diff & Stale Assumptions** tab |
| `e` | Export Decision Defense Dossier for the selected finding |
| `E` | Export full-run Decision Defense Dossier |
| `f` | Open deferral / acceptance / mitigation modal (`Enter` moves Rationale -> Owner or submits) |
| `?` | Open keybinding help modal (`Esc`, `?`, or `Enter` closes) |
| `q` | Quit |

## 5) Diff Runs, Verify Remediation Handoffs, and Verify Evidence (`vpp diff` & `vpp verify`)

Export a cryptographically sealed remediation handoff bundle for your engineering team or coding agent (`--format handoff-json` or `--format agent-pr-bundle`), and later verify on re-scan with `vpp diff` whether those exact findings closed cleanly (or failed the CI gate):

```bash
# Export an Agent-PR handoff bundle for clearing all KEV findings
vpp export --db .vpp.db --format agent-pr-bundle --goal clear-kev -o out/handoff_bundle

# Compare two runs and fail CI (exit 2) on stale assumptions or unverified handoffs
vpp diff --db .vpp.db --decisions decisions.yaml --fail-on stale-assumption
vpp diff baseline-run retest-run --db .vpp.db --verify-handoff out/handoff_bundle/handoff.json --fail-on handoff-unverified
```

Verify a `RunManifest` and its listed output artifact SHA-256 digests in read-only mode:

```bash
vpp verify out/runmanifest.json
```

## 6) Understand What Just Happened

Behind the scenes, VulnParse-Pin ran five local, offline-capable steps to turn raw scanner exports into an audit-ready patch plan:

1. **Validate & Detect Formats:** Checked file paths and symlink safety rules, then automatically identified each scanner report format (infrastructure, container, SAST, DAST, Nmap, or cloud OCSF).
2. **Stream & Deduplicate:** Streamed findings into your local `.vpp.db` workspace in bounded batches, merging duplicate alerts for the same vulnerability on the same asset while keeping every scanner's original evidence intact.
3. **Layer Threat Intel & VEX Context:** Enriched matched CVEs from local caches (NVD CVSS, FIRST EPSS v5 with 90-day velocity and Pre-KEV early warnings, CISA KEV, Exploit-DB, and optional GHSA/OSV/VulnCheck/EUVD feeds) and applied any OpenVEX or CycloneDX VEX statements safely.
4. **Score, Prioritize & Group Patch Actions:** Combined threat intelligence, confirmed network exposure, asset criticality, and explainable ML signals (shadow mode by default so baseline scores stay untouched) to rank findings under the default or CISA BOD 26-04 profile and compress them into the smallest set of concrete patch actions.
5. **Save History & Export Evidence:** Stored the full run in `.vpp.db` for future scan-over-scan diffs and exported your offline HTML/Markdown Decision Defense Dossier, Executive Roadmap, What-If Simulator, and tamper-evident `runmanifest.json`.

For the underlying pass DAG, database tables, and schema contracts, see [Architecture](Architecture.md) and [Pipeline System](Pipeline%20System.md).

## Next Steps

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md) — Step-by-step CISA BOD 26-04 3-day pre-patch forensic collection, IOC analysis, bundle verification, and waiver gating (`vpp triage plan|pack|verify`)
- [Operator Tutorial](Operator%20Tutorial.md) — End-to-end engineering walkthrough (multi-scanner fusion, 5-tier `assets.yaml`, `vpp assets`, `Scoring@3.0` + `BOD 26-04`, `Remediation@1.0` / `vpp simulate`, `vpp gui` & `vpp ui`, drift gates, dossiers, and air-gapped/container ops)
- [Usage](Usage.md) — Authoritative reference for all 14 subcommands, flags, and exit codes
- [Workflow Examples](Workflow%20Examples.md) — End-to-end MSSP, air-gapped, CI, `vpp assets`, `vpp simulate`, and scheduled drift workflows
- [Deployment Options](Deployment%20Options.md) — `vpp gui`, Docker, Docker Compose, Kubernetes CronJob, and systemd units
- [Output Interpretation](Output%20Interpretation.md) — Reading Dossiers, Roadmaps, Remediation Plans, Simulator HTML, `score_trace`, SSVC paths, and `RunManifest`
- [Upgrade and Migration](Upgrade%20and%20Migration.md) — Upgrading from `v1.2.x` to `v2.x`
- [Troubleshooting](Troubleshooting.md) — Quick fixes for DuckDB permissions, `vpp gui`/`vpp mcp` HTTP auth, `vpp assets`, offline caches, and TUI setup

## 5-Minute Checklist

- [ ] Install `vulnparse-pin` (includes `vpp gui`) or `vulnparse-pin[ui]` (adds Textual TUI) via `pipx` or `uv`
- [ ] Run `vpp demo --gui` (or `vpp demo`) and explore `.vpp-demo.db` and `vpp_demo_output/remediation_simulator.html`
- [ ] Run `vpp scan` on a real report to generate `.vpp.db`, a Decision Defense Dossier, and `runmanifest.json`
- [ ] Run `vpp simulate` or `vpp export --format remediation-md` to inspect minimum-patch remediation actions
- [ ] Run `vpp verify` on your `runmanifest.json` and `vpp diff` between two runs

> [!IMPORTANT]
> **Assistive Guide Only — Independent Validation & Customization:** VulnParse-Pin ships with practical defaults (`assets.yaml`, `config.yaml`, `scoring.json`, `decisions.yaml`, `--ml-mode`, and `--playbook-dir`), but it is an **assistive decision-support guide**—never a guarantee of security, non-compromise, or regulatory compliance. Tailor the configuration to match your organization's priorities and always validate scanner findings, patch plans, and forensic triage verdicts independently before taking production action.
