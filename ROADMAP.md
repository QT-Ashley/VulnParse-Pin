# Roadmap

This document tracks shipped milestones and upcoming work for VulnParse-Pin (`vpp`).

## Current Release: v2.1.0 – v2.1.2 (Apache-2.0 — Agentic MCP, Explainable Offline ML, Remediation@1.0, Inventory Compilers & Local Browser GUI)

**Status**: Shipped (Unified Agentic MCP + Explainable Offline ML + Minimum-Patch Remediation Optimizer + Automated Inventory Compilers + Zero-Dependency Local Browser GUI layered cleanly onto the `v2.0.0` / `v2.0.1` Apache-2.0 DuckDB baseline, expanding `.vpp.db` to 14 tables; `v2.1.1`–`v2.1.2` add production hardening, shipped ML threat-intel corpus, quarterly retraining pipelines, and contributor SSDLC standards)

- [done] **SSDLC Hardening, Shipped ML Corpus & Quarterly Retraining (`v2.1.2`)** — Shipped reference threat-intel corpus (`src/vulnparse_pin/resources/models/corpus/`) with `--corpus shipped` evaluation, automated quarterly ML retraining pipelines (.github & .gitlab), Glama MCP quality scoring, shared transactional deferral engine, and contributor SSDLC standards.

- [done] **Agentic MCP Server (`vpp mcp`) & SEP-1865 Workbench UI** — First-party stdlib JSON-RPC 2.0 MCP server (`src/vulnparse_pin/mcp/`) running read-only by default (`VppDatabase(..., read_only=True)`) over `stdio` or hardened `streamable-http` (`127.0.0.1:8765`, non-loopback Bearer via `--auth-token-env` + `hmac.compare_digest`, `Host`/`Origin` DNS-rebinding & CSWSH checks). Exposes 7 read-only tools (`vpp_run_overview`, `vpp_query_findings`, `vpp_explain_finding`, `vpp_remediation_plan`, `vpp_simulate_remediation`, `vpp_diff_and_drift`, `vpp_verify_manifest`) plus 3 opt-in `--allow-write` tools (`vpp_scan_and_diff`, `vpp_propose_deferral` with hash-chained `MCP_DEFERRAL_PROPOSED` ledger audit, `vpp_export_dossier` with `PermFileHandler` confinement), a zero-CDN SEP-1865 `ui://vpp/workbench.html` interactive HTML UI, and a turn-key `plugins/vpp-mcp/` plugin bundle.
- [done] **Explainable Offline ML (`ACI@3.0`), EPSS Velocity & Pre-KEV Breakout Detector** — Signed `< 2 MB` pure-Python distilled core models (`src/vulnparse_pin/resources/models/aci_v3_core.json` at `115,696` bytes, `pre_kev_v1_core.json` at `3,353` bytes, `.sig.json` SHA-256 / `VP_MODEL_HMAC_KEY` verification) plus optional `[ml]` (`onnxruntime`, MIT) and `[ml-train]` (`scikit-learn`, BSD-3-Clause) extras. Features `ml.mode: off | shadow | active` (`shadow` default preserving 100% `v2.0.x` baseline scores), top-K signed attributions in `score_trace["ml_aci"]`, 90-day `epss_history` velocity slopes (`epss_delta_7d`, `epss_delta_30d`, `epss_slope`), `vpp diff --fail-on pre-kev`, `vpp ml status|eval|calibrate|train` CLI, TUI `b` Pre-KEV filter, and `RunManifest` `ml_governance` (`model_hashes`) sealing. Strictly subordinated to hard CISA KEV `P1`, `BOD 26-04` SSVC, and `static_sast_p1_cap` rules.
- [done] **Minimum-Patch-Set Optimizer (`Remediation@1.0`) & Upgraded Counterfactual Simulator (`vpp simulate`)** — Greedy weighted set-cover optimizer (`src/vulnparse_pin/core/passes/Remediation/remediation_pass.py`) grouping active findings into ranked `upgrade_package`, `rebuild_image`, `remediate_service`, and `fix_code_location` actions persisted in `remediation_actions` / `remediation_action_findings`, read-only counterfactual simulation via `vpp simulate` and upgraded `vpp_simulate_remediation` selectors (`--action-id`, `--top`, `--action-type`, `--target`) and goals (`clear-kev`, `clear-p1`, `clear-3day`, `clear-pre-kev`, `risk-pct`), QBR Markdown/JSON exports, and standalone zero-CDN `simulator-html` (`vpp export --format simulator-html` and `remediation_simulator.html` in `vpp demo`).
- [done] **Automated `assets.yaml` Inventory Compilers, Drift Audit & Shadow Bootstrap (`vpp assets`)** — `vpp assets compile|audit|bootstrap` supporting `auto`, `netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `csv`, and `nmap-xml`, idempotent `--merge` preserving manually pinned criticality/exposure/owner overrides, honest `internet_facing: null` defaults for private-only cloud/CMDB assets, coverage drift gates (`--fail-on shadow|stale-rules|any`), and Shadow-IT stub generation.
- [done] **Zero-Dependency Local Browser GUI (`vpp gui` & `vpp demo --gui`)** — Core-install localhost browser workbench (`127.0.0.1:8787`, zero Node/Electron/CDN dependencies) unified with MCP `ui://vpp/workbench.html` (`mode="mcp" | "loopback" | "static-simulator"`, 7 tabs: Overview, What-If Simulator, Findings & Trace, Assets & Shadow IT, Deferrals & Waivers, Diff & Drift, Exports & Proof), 256-bit `X-VPP-CSRF` validation, CSP `frame-ancestors 'none'`, read-only by default, and opt-in `--allow-write` modals logging hash-chained `GUI_DEFERRAL_RECORDED` and `GUI_ASSET_RULE_PROMOTED` ledger events.
- [done] **Native Distro Packaging, Homebrew Tap & Supply-Chain Hardening** — Universal self-contained `.deb` (`amd64`, `arm64`) and `.rpm` (`x86_64`, `aarch64`) packages bundling relocatable CPython `3.12.16` and `[ui]` (`textual`) under `/opt/vulnparse-pin` with zero system Python required, GPG-signed APT (`https://pkg.vulnparse-pin.com/apt`) and DNF/RPM (`https://pkg.vulnparse-pin.com/rpm`) repositories published atomically to Cloudflare R2 (`packaging/build_linux_pkg.py`, `packaging/build_pkg_repos.py`, `packaging/r2_sync.py`), Homebrew tap (`QT-Ashley/homebrew-tap-vpp`) with CI-built precompiled bottles (`arm64_sequoia`, `x86_64_linux`, `arm64_linux`), build-time `vpp.1`/`vulnparse-pin.1` man pages and `bash`/`zsh`/`fish` completions (`packaging/generate_cli_assets.py`), and hardened release/CI supply-chain gates (40-char GHA SHA pins, `release_sha` checkout pinning, `SHA256SUMS.asc`, SLSA build provenance, and `@sha256:` pinned `Dockerfile`).

## Shipped Baseline: v2.0.0 – v2.0.1 (Apache-2.0, DuckDB Workspace & Hardening)

**Status**: Shipped (Clean forward relicense from AGPLv3+ to Apache-2.0 starting at `v2.0.0`; `v2.0.1` production edge-case & security hardening)

- [done] **Apache-2.0 Forward Cut & Zero-Copyleft Runtime** — Relicense `v2.0.0+` to `Apache-2.0` (`v1.0.0–v1.2.2` remain `AGPL-3.0-or-later`); replace LGPL `cvss` with clean-room Apache-2.0 CVSS v2/v3/v4 calculator; replace `defusedxml` with hardened streaming `lxml`; retire PyInstaller `--onefile` in favor of PEP 639 wheels, SLSA build provenance attestations, and isolated CycloneDX SBOM generation.
- [done] **DuckDB Local Workspace (`.vpp.db`)** — Persistent 12-table columnar workspace (`runs`, `assets`, `asset_aliases`, `findings`, `finding_evidence`, `finding_cves`, `enrichment_snapshots`, `aci_signals`, `scores`, `triage_decisions`, `diff_events`, `ledger_events`) with `0o600` POSIX creation perms, symlink rejection, Appender bulk ingestion, deterministic cross-scanner deduplication, and parameterized paged UI queries.
- [done] **Canonical v2 Identity & Pattern `assets.yaml` / `decisions.yaml`** — `aid_v2_` / `fid_v2_` identity, 5-tier asset matching (`alias`/`asset_id` → exact IP/FQDN/URI/image → longest-prefix CIDR → `fnmatchcase` glob → `unmatched_shadow` alert), and `DecisionsRegistry` predicate validation (`expires_at`, `in_kev`, `max_epss`, `max_epss_percentile`, `internet_facing`, `max_cvss`).
- [done] **Streaming Parsers & Bounded Sniffing** — 64 KB single-read `SchemaDetector` and UTF-8 BOM-safe streaming `FileInputValidator` (`--allow-large` up to 50 GiB); hardened `lxml.etree.iterparse` XML parsers (`nessus-xml`, `openvas-xml`, `qualys-xml`, `nmap-xml`); chunked UTF-8 C `JSONDecoder.raw_decode` + bounded `ijson` sniffing SARIF 2.1.0 (`sarif-2.1.0` for Trivy, Grype, Semgrep, CodeQL); streaming Nuclei JSONL (`nuclei-jsonl`); single-pass header-indexed CSV parsers.
- [done] **Threat Intelligence v2 & Unified Provenance** — NVD CVSS v4.0/v3.1/v3.0/v2.0 with `NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing` provenance; EPSS v5 `#model_version` + raw probability + percentile in signed `epss_cache.sqlite3`; full KEV metadata in `kev_cache.sqlite3`; GHSA `ghsa_package_index` PURL lookup; optional offline OSV cache (`osv_cache.sqlite3` with zip-traversal protection); negation-aware exploit heuristic separation (no KEV/Exploit double-count); DuckDB `populate_enrichment_snapshots()`.
- [done] **Dual-Track Scoring (`Scoring@3.0`), `ACI@2.0`, `Triage@2.0` (`--profile bod-26-04`), `TopN@2.0`, `Summary@2.0`** — Monotonic EPSS v5 piecewise breakpoints, Track A (`cve_threat`) + Track B (`exposure_weakness`) weighted by `detection_mode` Signal Reliability, CISA BOD 26-04 SSVC action/SLA mapping (`3-day + Forensic Triage`, `14-day`, `60-day`, `Fix on Upgrade`), SAST P1-cap guardrail, and `run_v2_duckdb_pipeline()`.
- [done] **Scan-over-Scan `DiffEngine` (`vpp diff`)** — Full outer join diffing across `.vpp.db` runs for new high-risk findings, threat-intel escalations, verified remediations, shadow-asset deltas, and stale-assumption deferral invalidations (`--fail-on p1|p2|kev|pre-kev|stale-assumption|none`, exit `2` on gate failure, with `pre-kev` added in `v2.1.0`).
- [done] **Decision Defense Dossiers, Client Executive Roadmaps & Subcommand CLI / Textual TUI** — Jinja2 self-contained HTML & Markdown Decision Defense Dossiers and Executive Roadmaps (`autoescape`, `md_escape`, zero external CDNs, custom `--template-dir`), streaming DuckDB CSV/JSON exporters, chunked `RunManifest` v2, subcommand CLI (`scan`, `demo`, `diff`, `ui`, `export`, `verify`, `defer`, `intel`) + legacy compat shim, 100% offline `vpp demo` pack, optional `vpp ui` (`vulnparse-pin[ui]`), CI templates (`examples/ci/`), and `benchmarks/bench_scale.py`.

- [done] **Portable Multi-Arch OCI Container (`ghcr.io/qt-ashley/vulnparse-pin`)** — Multi-stage non-root `Dockerfile` (`uid=10001`, `--read-only` rootfs compatible, `[ui]` Textual support) published on releases to `ghcr.io/qt-ashley/vulnparse-pin` (`linux/amd64`, `linux/arm64`) with pre-push read-only container smoke checks, SBOMs, and GitHub artifact provenance attestations.

---

## v2.2 — Planned (VEX Ingestion & Ecosystem Intelligence)

- [planned] **OpenVEX & CycloneDX VEX Ingestion** — Native VEX status parsing (`not_affected`, `affected`, `fixed`, `under_investigation`) with justification provenance fed into `Triage@2.0` and Decision Defense Dossiers.
- [planned] **Extended Threat Intelligence Overlays** — VulnCheck KEV++ exploit timelines and ENISA EUVD regional advisory overlays integrated into `enrichment_snapshots`.
- [planned] **Extended Enterprise CMDB Adapters (ServiceNow, Qualys/CrowdStrike Inventory APIs)** — Native adapters building on the `v2.1.0` `vpp assets` compiler foundation (AWS EC2, GCP Compute, Azure VM, NetBox JSON/CSV, generic CSV, and Nmap XML already shipped) to ingest enterprise CMDB and endpoint inventory feeds into validated `assets.yaml` rules and alias mappings.
- [planned] **Post-`v2.1.0` Ecosystem Packaging (Arch AUR, Nix Flake & Kali Upstream)** — Community and upstream distribution channels building on the shipped `v2.1.0` `.deb`/APT, `.rpm`/DNF, and Homebrew packaging rollout (`PKGBUILDs` for Arch AUR, a reproducible Nix flake, and upstream Kali Linux packaging submission).

---

## v2.3 — Planned (Signed Enclave Bundles, GRC Packs & ITSM Adapters)

- [planned] **Air-Gapped Wheelhouse Bundles & Cosign Container Signatures** — Pre-packaged offline wheelhouse release tarballs and optional keyless Cosign OCI signatures layered alongside existing GitHub attestations for restricted enclaves.
- [planned] **`vpp bundle` Offline Evidence & Intel Bundles** — Cryptographically signed, portable archive bundles packaging `.vpp.db`, feed snapshots, and `RunManifest` verification chains for air-gapped handoff.
- [planned] **GRC & Federal Compliance Export Profiles** — Native eMASS and FedRAMP POA&M export templates alongside existing Decision Defense Dossiers and Executive Roadmaps.
- [planned] **Multi-Run Trend Analytics, Ticketing & SIEM Adapters** — Historical SLA burn-down metrics across `.vpp.db` runs, Jira/ServiceNow issue sync, and Splunk HEC / OpenSearch / Slack / Teams / PagerDuty adapters.

---

## Historical v1.x Milestones (AGPL-3.0-or-later)

### v1.2.0 – v1.2.2 — Released (2026-04-24 to 2026-04-27)

- [done] **Whole-of-CVEs scoring (`Scoring@2.0`) & `ACI@1.0`** — Bounded-decay contributor CVE aggregation, per-finding `score_trace`, Attack Capability Inference pass, and phrase-quality benchmark harness.
- [done] **GHSA enrichment & Nmap context (`nmap_adapter@1.0`)** — Opt-in `--ghsa` online/offline enrichment with signed SQLite cache and opt-in `--nmap-ctx` open-port tie-breaks.
- [done] **Resilient ingestion & webhook delivery** — CSV delimiter/malformed-row guardrails, ingestion confidence tiers, and HMAC-SHA256 signed scan-complete webhooks.
- [done] **`v1.2.2` security & regression hardening** — EPSS HTTPS downgrade guard, NVD runtime SQLite policy wiring, webhook retry honoring `max_retries`, and Windows CSV newline fix.

### v1.1.1 — Released (2026-04-05)

- [done] **Config & Enrichment seam contracts** — 4-stage `ConfigSource` / `ConfigValidator` / `ConfigProjector` refactor (ADR-0001), Enrichment Seam Contract (ADR-0002), Draft 2020-12 config schema validation, pass dependency DAG validation, and `--output_all BASENAME`.

### v1.1.0 — Released (2026-03-29)

- [done] **Auditability & provenance (`RunManifest` + `LedgerService`)** — Append-only SHA-256 hash-chained decision ledger, `--verify-runmanifest`, derived asset criticality, and `PostEnrichmentIndex`.
