# Why VulnParse-Pin Exists

Vulnerability programs rarely fail from lack of data. They fail from lack of usable, defensible prioritization and patch guidance.

VulnParse-Pin (`vpp`) exists to make vulnerability triage, patch planning, and waiver governance deterministic, explainable, and offline-ready in **v2.1.0** (`Apache-2.0`).

Organizations are inundated with overlapping alerts across infrastructure scanners, container/SAST tools, and DAST probes—making it difficult to answer basic operational questions: *Which few fixes cut the most real-world risk right now? Which deferred waivers just went stale? Which hosts aren't even in our inventory?*

- Research from FIRST EPSS and CISA KEV consistently shows that only a **small** percentage of vulnerabilities drive the majority of real-world exploitation. VulnParse-Pin's dual-track scoring and CISA BOD 26-04 SSVC engine focus teams on actively exploited and Pre-KEV breakout threats while cutting noise from low-likelihood alerts.

## The core gap

Scanner output is valuable, but raw scan files leave four major gaps between detection and action:

- **Fragmented tools and duplicate noise:** Nessus, OpenVAS, Qualys, Trivy, Semgrep, and Nuclei emit incompatible schemas and repeat alerts across the same assets without a shared reliability weighting.
- **No action compression:** CVSS severity labels produce hundreds of per-CVE tickets instead of showing which package upgrades, image rebuilds, or service fixes clear the most risk at once.
- **Drifting inventories and silent waiver rot:** Manual `assets.yaml` files fall behind cloud and network changes, while risk acceptances go stale silently when a CVE enters KEV, EPSS spikes, or exposure changes.
- **Missing safety rails for AI agents and auditors:** Autonomous coding agents need read-only, workspace-confined proof rather than raw scanner dumps, and auditors or clients expect self-contained evidence—not fragile spreadsheets.

## What VulnParse-Pin v2.1.0 changes

VulnParse-Pin turns raw multi-scanner exports into a persistent 14-table DuckDB workspace (`.vpp.db`) and a verifiable decision stream:

- **Cross-scanner deduplication & enrichment:** Streaming format detection and normalized `aid_v2_` / `fid_v2_` identities enriched offline with CISA KEV, FIRST EPSS v5 (plus 90-day velocity slopes), NVD CVSS provenance, Exploit-DB, GHSA, and OSV.
- **Dual-track prioritization & explainable offline ML:** `Scoring@3.0`, `ACI@3.0` / Pre-KEV breakout detection (`vpp ml`), and `Triage@2.0` (`--profile bod-26-04` SSVC and `default`) keep every score backed by an inspectable `score_trace`.
- **Minimum-patch optimization & counterfactual simulation:** `Remediation@1.0`, `vpp simulate`, and standalone `simulator-html` exports show which ranked patch actions clear KEV, P1, Pre-KEV, or target risk percentages before teams open tickets.
- **Automated inventory & assumption drift gates:** `vpp assets compile|audit|bootstrap` turns NetBox, AWS EC2, GCP, Azure, CSV, and Nmap exports into `assets.yaml` rules while catching Shadow IT (`--fail-on shadow|stale-rules|any`), and `vpp diff` gates CI on stale waivers or Pre-KEV breakouts (`--fail-on p1|p2|kev|pre-kev|stale-assumption|none`).
- **Offline workbenches & agent safety rails:** Explore runs in the zero-dependency localhost browser GUI (`vpp gui` / `vpp demo --gui`), optional terminal UI (`vpp ui`), or read-only-by-default MCP server (`vpp mcp` + `ui://vpp/workbench.html`), and verify everything read-only via `RunManifest` v2 (`vpp verify`).

## Design principles

- **Transparent over opaque:** every score, ML attribution, SSVC branch, and deferral decision carries an inspectable trace.
- **Deterministic over ad hoc:** stable canonical identities, repeatable DuckDB pass outputs, and signed offline caches.
- **Secure-by-default over convenience-only:** fail-closed path/symlink checks, read-only-by-default `vpp gui` and `vpp mcp`, 256-bit CSRF/CSP browser protections, and sanitized exports.
- **Scale-aware over best-case-only:** streaming parsers and DuckDB vectorized execution benchmarked up to `700,000` multi-scanner findings.
- **Composable over monolithic:** clean pass contracts and 13 focused CLI subcommands (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `assets`, `simulate`).

## Who benefits

- **DevSecOps & AppSec teams:** Compress noisy multi-scanner feeds into minimal patch actions and fail CI when waivers go stale or Pre-KEV momentum spikes.
- **AI / IDE & MCP workflows:** Connect coding and patching agents to a read-only, workspace-confined policy and proof rail.
- **MSPs, vCISOs & pentesters:** Run live what-if patch simulations, share zero-CDN `remediation_simulator.html` and Executive Roadmaps, and keep client asset inventories current with `vpp assets`.
- **Federal, GRC & air-gapped teams:** Enforce CISA BOD 26-04 SSVC SLAs offline and verify tamper-evident `RunManifest` chains without network egress.

## Bottom line

VulnParse-Pin exists because vulnerability management needs an open, fast, offline-capable bridge between raw scanner findings and defensible operational decisions.
