<!-- markdownlint-disable MD024 -->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) where practical.

## Upgrade Notes

- **Clean License Cut at `v2.0.0`**: Releases `v1.0.0–v1.2.2` remain licensed under `AGPL-3.0-or-later`. Starting with `v2.0.0`, VulnParse-Pin is licensed under `Apache-2.0` with zero copyleft Python runtime dependencies.
- **Subcommand CLI**: 14 shipped subcommands (`vpp scan`, `vpp demo`, `vpp diff`, `vpp ui`, `vpp gui`, `vpp export`, `vpp verify`, `vpp defer`, `vpp intel`, `vpp ml`, `vpp mcp`, `vpp assets`, `vpp simulate`, `vpp triage`) with a transparent compatibility shim for legacy flags (`-f`/`--file`, `--demo`, `--verify-runmanifest`).
- **Offline `vpp demo`**: `vpp demo` runs 100% offline in under 2 seconds using a compact bundled multi-scanner demo pack and miniature intelligence snapshot, emitting Decision Defense Dossiers, Executive Roadmaps, `remediation_simulator.html`, and `RunManifest` v2 (`vpp demo` opens `vpp ui`; `vpp demo --gui` launches the zero-dependency browser workbench).
- **Persistent DuckDB Workspace**: Runs persist into a 17-table `.vpp.db` workspace (`0o600` POSIX permissions) enabling scan-over-scan `vpp diff`, Decision Defense Dossiers, counterfactual patch simulation (`vpp simulate`), BOD 26-04 forensic triage tracking (`triage_runs`), zero-dependency browser GUI (`vpp gui`), and optional Textual TUI (`pip install "vulnparse-pin[ui]"`).
- **Native Distro Packages & Homebrew (`[ui]` Bundled)**: Universal `.deb` (`amd64`, `arm64`) and `.rpm` (`x86_64`, `aarch64`) packages from `https://pkg.vulnparse-pin.com` and Homebrew bottles (`brew install qt-ashley/tap-vpp/vulnparse-pin` via `QT-Ashley/homebrew-tap-vpp`) bundle `[ui]` (`textual`), `vpp.1`/`vulnparse-pin.1` man pages, and `bash`/`zsh`/`fish` completions out of the box. Linux `.deb`/`.rpm` packages also embed relocatable CPython `3.12.16` under `/opt/vulnparse-pin`, requiring zero system Python setup.
- **Config & Scoring `v2`**: Packaged configs advance to `version: v2` (`config.yaml`, `scoring.json`), adding monotonic EPSS v5 piecewise breakpoints, `NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing` CVSS provenance, Signal Reliability weights, and `--profile bod-26-04` SSVC triage. Legacy `v1` config files continue loading with structured migration warnings.

## [Unreleased]

## [2.2.0-rc1] - 2026-12-16 Proven Accuracy Campaign, Remediation Handoff, OCSF Cloud Ingestion, Native VEX & Zero-Server GitOps

### Added

- **Official MCP Registry, Glama & IDE Discovery Manifests (`server.json`, `glama.json`, `mcp.json`, `.mcp.json`, `plugins/vpp-mcp/`)**: Published official MCP Registry, Glama, and agent-plugin metadata manifests so MCP clients and registries can discover, verify, and launch the local VulnParse-Pin MCP server automatically.
- **Enriched MCP Tool Discovery, Guided Workflow Prompts & Cold-Workspace Introspection (`src/vulnparse_pin/mcp/`, `src/vulnparse_pin/cli/subcommands/surfaces_cmd.py`)**:
  - Added human-readable tool titles, behavioral annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), and Draft 2020-12 `outputSchema` response contracts across all `13` MCP tools so AI agents and IDE clients can reliably parse and validate structured outputs.
  - Added `4` built-in guided MCP workflow prompts (`vpp_triage_overview`, `vpp_bod_26_04_forensic_readiness`, `vpp_simulate_and_handoff`, `vpp_audit_drift_and_waivers` via `prompts/list` and `prompts/get`), `resources/templates/list` support, and `serverInfo.title` (`"VulnParse-Pin MCP Server"`).
  - Enabled automatic zero-side-effect cold-workspace MCP introspection so clients and registries can connect and inspect tools, prompts, and resources before a DuckDB workspace exists—without creating orphan database files or directories.
- **Automated CISA BOD 26-04 "3-Day Tier" Forensic Triage Runner (`vpp triage`, `vpp verify`, `vpp defer`, `vpp diff`, `vpp mcp`, `vpp gui`, `benchmarks/triage_drill/`)**:
  - Added the `vpp triage` CLI subcommand (`plan`, `pack`, `verify`) and unified `vpp verify` support for `TriageEvidenceManifest@1.0`, expanding the CLI to `14` subcommands with zero new core runtime dependencies.
  - Shipped `7` CISA 6-step `TriagePlaybook@1.0` YAML playbooks (`windows_iis_web_rce`, `linux_service_container_privesc`, `appliance_fortinet_fortios`, `appliance_paloalto_panos`, `appliance_ivanti_connect_secure`, `windows_os_baseline`, `linux_os_baseline`) backed by schema validation and a 3-tier hybrid router combining exact CVE and vendor-appliance matching, the third signed pure-Python ML model (`triage_archetype_v1_core.json`, `70,831 B`, `0.9643` held-out accuracy, `0.9985` macro ROC-AUC, `11/11` OOD refusal, plus optional reference corpus data), CWE/ACI heuristics, and OS baselines.
  - Added a zero-interpolation collector generator emitting read-only PowerShell (`.ps1`) and POSIX `/bin/sh` (`.sh`) scripts with configurable `--collection-workspace` / `-WorkspaceDir` / `--workspace-dir`, symlink and reparse-point rejection, disk-headroom (`--min-free-mb`) and byte-cap (`--max-artifact-mb`, `--max-bundle-mb`) guards, while generating manual vendor DFIR checklists (`guides/PLAYBOOK_<asset>.md`) without executable scripts for edge appliances.
  - Added a ReDoS-safe offline IOC analyzer (evaluating `line_regex`, `field_match`, `file_hash`, and `process_lineage` rules) and a fail-closed evidence packager/verifier enforcing `32 MiB` manifest, `4,096` ingested raw artifacts / `4,160` sealed bundle files (`8,320` archive/walk entries), `1 GiB` extracted bytes, `512 MiB` archive, and `25.0:1` ratio caps, optional HMAC-SHA256 signing via `VP_TRIAGE_HMAC_KEY`, and deterministic verdicts (`CLEAN_NO_IOC_DETECTED`, `SUSPICIOUS_ESCALATE_IR`, `INCONCLUSIVE_MISSING_ARTIFACTS`).
  - Sealed packed evidence bundles with the complete `PLAYBOOK.md`, per-asset `guides/*.md`, read-only collector scripts (`scripts/*.sh` marked executable `0o700` on disk and in deterministic `.tar.gz` archives; `scripts/*.ps1` stored as `0o600` on disk and `0o644` in `.tar.gz`), and mandatory `triage_plan.json`, while rejecting non-empty `--output-dir` targets, unmanifested extra files, and duplicate artifact basenames.
  - Added DuckDB table #17 (`triage_runs`), database-backed BOD 26-04 forensic deferral gating (`vpp defer --triage-manifest`, `--asset-id`, `--triage-hmac-env`, `--require-hmac`; `vpp triage pack --emit-decision-fragment`; invalidation codes `forensic_triage_missing`, `forensic_triage_not_clean`, `forensic_triage_unregistered`, `forensic_triage_digest_mismatch`, `forensic_triage_scope_mismatch`), `vpp diff --fail-on triage-unverified`, MCP tools `vpp_list_triage_runs` (`read` scope) and `vpp_create_triage_plan` (`triage` scope, `16 MiB` rollback cap), the Overview **3-Day Forensic Triage Readiness (BOD 26-04)** GUI card (`GET /api/triage-runs`), dedicated **8. Forensic Triage** workbench tab (expanding the browser workbench to 8 tabs while remaining `< 200 KB` with zero raw HTML injection, safe Markdown/script inspection, a live Copy CLI bar, and `--allow-write` plan/pack/verify endpoints via `/api/rpc` and `/api/triage/{plan,pack,verify}`), and the 6-scenario offline drill (`benchmarks/triage_drill/run_bod_26_04_drill.py`).
  - Hardened GUI Tab 8 read-only artifact inspection and governance: added `.jsonl`/`.ndjson` and bounded nested `artifacts/...` path inspection (up to 8 segments), unconditional workspace and config root confinement on triage reads, HMAC and DuckDB target verification before backfilling unregistered `VERIFIED` bundles, and graceful preview fallbacks for `.tar`/`.zip` archives or oversized payloads (`> 2 MiB` file / `> 64 MiB` archive).
  - Hardened CLI and diff triage governance: added `.tar` archive auto-detection in `vpp verify`, atomic rollback in `vpp triage pack` on non-clean `--emit-decision-fragment` refusal or unwritable `--db`, fail-closed exit `1` on `vpp triage verify --db` write failure, mandatory per-target `triage_plan.json` pairing in `vpp defer --triage-manifest`, and BOD 26-04 3-day DuckDB `triage_runs` attestation plus malformed saved-assumption-state invalidation in `vpp diff` both with and without `--decisions`.
- **5-Minute Persona Quickstart Guides & README Profiles (`documentation/docs/Quickstart - *.md`, `README.md`)**: Added four role-based 5-minute onboarding guides (Solo SysAdmin & Power Users, MSP & Pentester, DevSecOps / CI / SRE, and FCEB Operators) alongside refreshed `README.md` quickstart profiles so practitioners can pick the exact commands for their environment.
- **Assistive-Guide & Independent-Validation Disclaimers**: Added prominent plain-English disclaimers across generated triage reports, collector kits, GUI Tab 8, `README.md`, and operator documentation reminding operators that forensic playbooks, collector scripts, and automated verdicts are assistive guidance requiring independent verification before production remediation or incident-response closure.
- **MCP & GUI Security Hardening (`vpp mcp`, `vpp gui`)**:
  - Added untrusted scanner-text framing and control/ANSI sanitization so scanner titles, remediation strings, and VEX prose returned to MCP clients are clearly bounded against prompt injection.
  - Added granular `--mcp-scopes` (`read`, `export`, `handoff`, `defer`, `scan`, `triage`) on `vpp mcp` across `13` tools (`8` read-only + `5` write-gated; write scopes strictly require `--allow-write`) and explicit `--allowed-host` support for non-loopback bindings while blocking wildcard `0.0.0.0`/`::` host headers fail-closed.
  - Hardened `vpp gui` local HTTP enforcement with `Sec-Fetch-Site`, `Origin`, `Referer`, constant-time `X-VPP-CSRF`, deferred `Expect: 100-continue` validation, and optimistic concurrency control (`ETag` / `If-Match` / expected SHA-256 -> HTTP `409 Conflict`).
- **`RemediationHandoff@1.0` & Closed-Loop Verification (`vpp export`, `vpp diff`, `vpp mcp`, `vpp gui`)**:
  - Shipped the signed `RemediationHandoff@1.0` contract (persisted in DuckDB with automatic migration, optional HMAC signing via `--handoff-hmac-env`, signed webhook dispatch, and deterministic `Agent-PR` bundles containing `handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS`).
  - Added `vpp export --format handoff-json|agent-pr-bundle`, MCP tool `vpp_create_handoff`, and interactive `vpp gui` **Handoff Builder** + **Shadow-IT Quick-Tag** modals.
  - Added closed-loop verification via `vpp diff --verify-handoff <handoff.json>` (plus `--base`/`--target` aliases and `--fail-on handoff-unverified`), verifying baseline run binding and non-empty verification contracts (expected closed findings, touched assets, and zero new P1/KEV exposure on touched assets) while classifying handoffs deterministically across five statuses: `VERIFIED_CLOSED`, `PARTIALLY_CLOSED`, `UNRESOLVED`, `UNVERIFIED_ASSET_MISSING` (preventing host-dropped or empty scans from minting false closures), and `REGRESSED_OR_NEW_EXPOSURE`.
- **4-Layer Proven Accuracy Campaign, Per-Source Benchmarks & 32 GB Scale Hardening (`benchmarks/accuracy/`, `benchmarks/bench_per_source.py`, `benchmarks/bench_scale.py`, `examples/v22-accuracy-and-scale-reports/`)**:
  - Added an offline-reproducible 4-layer accuracy suite (`benchmarks/accuracy/run_accuracy_suite.py` and `benchmarks/accuracy/accuracy_scorecard.json`) covering strict no-lookahead temporal backtesting (`cutoff_year=2025`, `46.03%` alert-volume reduction at 80% recall vs `CVSS >= 7.0`, ECE `0.037–0.040`), a labeled 8-scanner ground-truth corpus (`1.0` extraction, `1.0` dedup F1, `0.0` false-merge rate across multi-NIC merges and NAT non-merge traps), and OCSF/VEX extension gates.
  - Added `benchmarks/bench_per_source.py`, `scripts/generate_v22_validation_reports.py`, and 6 sanitized public reports under `examples/v22-accuracy-and-scale-reports/` (`README.md`, `accuracy_validation_report.md`, `per_source_benchmark_report.md`, `operational_closed_loop_simulation_report.md`, `lifecycle_scaling_benchmark_report.md`, `sanitized_v22_benchmark_summary.json`) covering all 11 finding streams (`7,687.66–37,983.69` findings/s, `100%` completeness), 9-format + cloud OCSF fusion (`88.70%` compression / `0` false merges), 4 VEX/GitOps/extended-intel overlays, and all 11 `vpp assets compile` CMDB compilers (`3,841.06–7,899.12` records/s).
  - Hardened high-scale DuckDB operation with validated memory, thread, and temporary-directory limits, post-commit WAL checkpointing (`0 B` WAL after commit), bounded two-phase Dossier/simulator rendering, and verified full-lifecycle scale telemetry up to `1,000,000` raw findings (`560,706` unique) and a 15-service multi-subnet closed-loop fleet.
- **OCSF Cloud Security Ingestion (`2002` & `2003`) & Cloud Asset Correlation**:
  - Added a streaming OCSF Vulnerability Finding (`2002`) and Compliance Finding (`2003`) parser supporting single JSON objects, arrays, envelopes, JSONL, and bounded `.json.gz`/`.jsonl.gz` streams (with decompression-ratio, byte, and nesting-depth caps) plus 64 KiB gzip schema sniffing.
  - Added normalized AWS ARN, GCP resource path, and Azure Resource ID asset correlation with anti-false-merge guards and `cloud_cspm` (`0.85`) signal reliability scoring.
- **Native VEX Governance (`OpenVEX v0.2.0` & `CycloneDX 1.5/1.6`), VulnCheck KEV++ & ENISA EUVD Overlays, and Enterprise CMDB Adapters**:
  - Added `--vex <file>` support on `vpp scan` persisting VEX statements and manifest digests into DuckDB and `RunManifest`, enforcing fail-closed justification/impact requirements for `not_affected` suppressions, and recording hash-chained `VEX_CONFLICT_OVERRIDE` ledger events whenever active CISA KEV, `BOD 26-04` P1, or active DAST evidence overrides a VEX suppression claim.
  - Added signed `0o600` SQLite overlays for `--vulncheck-kev` and `--euvd` (offline snapshot ingestion and pinned-IP HTTPS sync via `vpp intel sync`), keeping `BOD 26-04` statutory CISA-KEV-only boundaries strictly untouched while providing bounded supplemental risk signal under the default profile.
  - Added offline `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, and `crowdstrike-hosts-json` CMDB compilers (`vpp assets compile --source ...`) alongside a standalone zero-dependency pinned-IP snapshot collector (`scripts/pull_cmdb_snapshot.py`).
- **Zero-Server GitOps Overlays (`assets.d/` & `decisions.d/`) & Fragment Export (`vpp defer`, `vpp mcp`, `vpp gui`)**:
  - Extended `--assets` and `--decisions` across CLI, MCP, GUI, and TUI to accept either a single YAML file or a directory (`assets.d/` / `decisions.d/`) loaded in deterministic lexicographic order with fail-closed duplicate-ID/key conflict detection, symlink/non-regular file rejection, 32 MiB/file & 64 MiB/dir caps, single-pass parse+hash calculation, and deterministic aggregate SHA-256 digests.
  - Added zero-DB-write GitOps PR fragment export (`vpp defer --output-fragment`, `vpp defer --fragment-dir`, `--expected-sha256`, MCP `vpp_propose_deferral` fragment mode, and the read-only GUI Copy GitOps Fragment YAML action) alongside directory-locked `.vpp.lock` optimistic concurrency (`409 Conflict` / `ETag` / `If-Match`) and exact-fragment + DuckDB rollback.
- **Refreshed `v2.2.0` MCP Agent, Closed-Loop Handoff & Browser GUI Demo Capture (`documentation/demo/vpp-demo.tape`, `documentation/img/vpp-demo.gif`)**: Replaced the `v2.1.0` TUI-only capture with a `1280x720` terminal + live `vpp gui` walkthrough demonstrating offline `BOD 26-04` triage, scoped `vpp mcp --mcp-scopes read,handoff` KEV simulation, prompt-sanitized `Agent-PR` handoff creation with fail-closed out-of-scope deferral denial, closed-loop `vpp diff --verify-handoff` (`VERIFIED_CLOSED`), `vpp verify` manifest verification, and interactive browser GUI inspection (Overview, What-If Simulator + Signed Handoff Preview, Findings & score traces/`ACI@3.0`, Shadow IT `assets.d/` GitOps YAML export, and Diff & Drift), guarded against future version drift in `scripts/check_release_drift.py`.
- **Hardened `v2.2.0` Copy-Paste CI Starter Templates (`examples/ci/`):** Added two closed-loop GitOps starter pipelines ([`github-actions-vpp-closed-loop-gitops.yml`](examples/ci/github-actions-vpp-closed-loop-gitops.yml) and [`gitlab-ci-vpp-closed-loop-gitops.yml`](examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml)) alongside upgraded [`github-actions-trivy-vpp.yml`](examples/ci/github-actions-trivy-vpp.yml) and [`gitlab-ci-trivy-vpp.yml`](examples/ci/gitlab-ci-trivy-vpp.yml) templates—featuring 40-character SHA-pinned GitHub Actions, digest-pinned `aquasec/trivy:0.69.3@sha256:...` and `python:3.12-slim@sha256:...` images, root `permissions: {}`, `persist-credentials: false`, `assets.d/`/`decisions.d/` auto-detection, Shadow-IT audit, closed-loop `RemediationHandoff@1.0` PR/MR verification (`--verify-handoff --fail-on handoff-unverified`), fork-PR and symlink-safe Step Summary / PR comment guards, and MR `policy: pull` `.vpp.db` cache isolation.
- **Field Testers & Design Partners CTA (`README.md`)**: Added a practitioner call-to-action inviting real-world scanner exports and workflow feedback.

### Changed

- **CLI & MCP Modularization Behind Backwards-Compatible Façades**: Split CLI and MCP command dispatchers into focused per-command and per-handler modules behind backwards-compatible façades while preserving existing imports and zero circular dependencies.

### Fixed

- **Homebrew Bottle GitHub Releases 404 Fix & Asset Verification Gate (`packaging/build_homebrew_bottle.py`, `.github/workflows/release.yml`, `.github/workflows/release-rehearsal.yml`, `.gitlab-ci.yml`)**:
  - Updated Homebrew bottle tarball naming to emit single-hyphen release filenames (`vulnparse-pin-<version>.<tag>.bottle.tar.gz`) matching Homebrew's GitHub Releases download URL layout (previously emitted double-hyphen filenames, causing `brew install` HTTP `404` errors).
  - Added fail-closed bottle filename and SHA-256 verification gates (`render-formula --verify-bottle-dir`) across release and rehearsal pipelines so every run validates exact bottle assets on disk before publishing.
- **Phase 1 Security & Reliability Hardening (`V22-001`–`V22-018`)**:
  - Hardened stdio MCP header framing (8 KiB `\n`-terminated headers, rejection of non-finite JSON constants), bracketed IPv6 `Host` parsing, deferred `Expect: 100-continue` validation, DuckDB initialization cleanup and non-reentrant transaction guards, zero-source-write read-only snapshot copies, strict finite/non-boolean numeric checks, atomic diff and ledger event replacement, SQL-aggregated GUI deferrals overview, literal release tag verification, PEP 440 wheel version conversion in `scripts/check_release_drift.py`, and SemVer-safe Linux RPM/DEB packaging normalization.
- **Round 2 SSDLC Hardening & Ergonomics Pass (`R2-01`–`R2-45`, `tests/test_v22_r2_bug_hunt_gates.py`)**:
  - **Inventory, Parsers & Governance Rules**: Resolved cloud asset audit aliases and S3 anti-false-merge boundaries in `vpp assets audit`; hardened SARIF detection past 70 KiB and OCSF prose vs. real SARIF discrimination; normalized OCSF CWE and cloud identifiers; buffered Qualys XML vulnerability elements appearing before host metadata; ranked decision matches by specificity over wildcards and rejected case-colliding decision IDs.
  - **Enrichment, Signed SQLite Caches & OpenVEX**: Enforced strict `--re-enrich` ransomware boolean normalization and per-CVE verified exploit scoping; verified read-only SQLite cache mounts (`0o555`/`0o400`/`0o444`) alongside symlink-safe file locking and bounded local feed caps; enforced strict OpenVEX subcomponent PURL scoping and UTC ISO-8601 statement precedence; routed DuckDB writes through atomic transactions.
  - **Prompt Sanitization, Workspace Anchoring, Remote Auth & 6-Domain Docs**: Propagated recursive untrusted taint framing with depth caps across nested structures; anchored MCP workspace roots and sibling `assets.d/`/`decisions.d/` discovery; improved `--enforce-root-read` ergonomics across `vpp demo`, `vpp ui`, `vpp mcp`, and `vpp gui`; suppressed automatic browser launch on `vpp gui` when `--auth-token-env` is active while enforcing `401 Unauthorized` across `/`, `/healthz`, and `/api/*`; expanded 6-domain operational workflow documentation and sanitized public validation reports.
- **Round 3 SSDLC Hardening & Seam Pass (`R3-01`–`R3-44` & `R3-AUD-01`–`R3-AUD-18`, `tests/test_v22_r3_bug_hunt_gates.py`)**:
  - **Config, Parsers, VEX & Inventory Precision**: Added `enrichment.signal_reliability` 4-layer config precedence with JSON Schema parity, stricter RFC 4180 CSV and EOF validation, clean GCP Compute vs. ServiceNow auto-detection separation, trailing Qualys VMDR v2 `<GLOSSARY>` preloading, OCSF device and ECS container isolation, bracketed IPv6 Nuclei URL parsing, OpenVAS root-tag checks, Qualys CSV `Severity=0` (`Informational`) mapping, and order-invariant multi-CVE VEX suppression with persisted subcomponent PURL matching requirements.
  - **Signed SQLite Caches, Enrichment, TopN & Webhook Hardening**: Enforced verified read-only SQLite mounts with integrity checks and fail-closed rejection of unexpected `-journal`/`-wal`/`-shm` sidecars, `0o000` unreadable files (even under UID 0), and post-verify swap attempts across all 6 SQLite caches (including under `--refresh-cache` / `--allow-regen`), unique `.tampered.<UTCSTAMP>.<pid>.<hex>` quarantine suffixes with fail-closed collision handling across SQLite and raw feed caches, CVE-scoped PURL/ecosystem isolation, exact sequential-vs-parallel `TopN` parity, and TLS SNI preservation with pinned-IP TCP dialing for webhooks.
  - **CLI, MCP, GUI, TUI & CI/CD Reliability**: Added upfront pre-egress validation for local feed paths, SSRF, and symlinks, single-feed `vpp intel sync` NVD cache isolation, CLI/MCP handoff auto-verification and Dossier truncation parity, graceful read-only `$HOME`/`--decisions` startup for `vpp ui` with a read-only deferral guard, atomic MCP handoff/bundle rollback and pre-directory-creation protected-path refusal, `@sha256:`-pinned `.gitlab-ci.yml` container images enforced by `scripts/check_release_drift.py`, and least-privilege top-level `permissions: {}` on `docs-pages.yml`.
- **Round 4 Parity & Security Hardening (`R4-08`–`R4-14`, `R4-AUD-01`–`R4-AUD-04`)**: Enforced consistent lock ordering across parallel MCP tool invocations; unified `vpp_scan_and_diff` workspace config hashing, SQLite fail-closed verification, and file-permission policy enforcement; aligned CLI and MCP `--re-enrich` Pre-KEV/EPSS/GHSA/OSV enrichment, `ml.mode=off` handling, corroboration-reason merging, and legacy-schema compatibility; guarded portable MCP sessions without `--workspace-root` against overwriting protected configs; and enforced pre-dereference symlink checks when launching `vpp mcp` and `vpp gui`.

### Security

- **Forensic Triage Archive & Log-Ingestion Safety (`src/vulnparse_pin/triage/packager.py`, `src/vulnparse_pin/triage/analyzer.py`)**: Rejected duplicate, case-colliding, Unicode-equivalent, trailing-slash regular members, and file-vs-directory colliding archive entries across `.tar.gz`, `.zip`, and GUI bundle previews, and enforced a 64-level JSON nesting limit in the offline triage analyzer.
- **Playbook Regular-Expression Safety (`src/vulnparse_pin/triage/playbook_loader.py`)**: Replaced string heuristics with Python standard-library AST validation (`re._parser`) for custom forensic triage playbooks so backreferences, nested quantifiers, unguarded repeats, and overlapping-branch CPU backtracking patterns fail closed before compilation.
- **Atomic Filesystem, Symlink/Hardlink/FIFO & Rollback Guarantees (`src/vulnparse_pin/io/pfhandler.py`, `src/vulnparse_pin/storage/db.py`, `src/vulnparse_pin/core/{handoff,deferral_tx}.py`, `src/vulnparse_pin/app/output.py`)**: Enforced parent-directory-pinned atomic writes (`O_DIRECTORY | O_NOFOLLOW`), non-blocking/exclusive/hardlink-safe file checks (`O_NONBLOCK`, `O_EXCL`, `st_nlink <= 1`), and non-aborting multi-file and database rollbacks across CLI exports, remediation handoffs, deferrals, and forensic triage runs.
- **Cold-Database & Protected-Workspace Guards (`src/vulnparse_pin/core/assets_context.py`, `src/vulnparse_pin/mcp/handlers/dispatcher.py`, `src/vulnparse_pin/cli/`, `src/vulnparse_pin/ui/`)**: Enforced zero-orphan cold-DB and run-scope pre-validation across CLI, MCP, and GUI write surfaces, alongside unified target protection (`assert_decision_target_not_protected`) preventing decision, export, or triage writes from overwriting asset inventories (`assets.yaml`, `assets.d/`), active `config.yaml` files, or DuckDB workspaces.
- **Cross-Run VEX Re-Evaluation & Offline Showcase Verification (`src/vulnparse_pin/core/{diff_engine,vex}.py`, `scripts/generate_validation_showcase.py`)**: Enforced strict database-backed VEX re-evaluation during `vpp diff` (reopening stale `vex_not_affected` statuses when no valid, non-overridden VEX statement applies), subcomponent PURL scope enforcement, and canonical-only `<script>` plus `HTMLParser` external-URL verification for standalone offline simulator and HTML showcase reports.

## [2.1.2] - 2026-12-08 SSDLC Security Hardening, Shipped ML Corpus, Quarterly Retraining & Contributor Standards

### Added

- **SSDLC Contributor Standards & PR/MR Templates (`CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `.gitlab/merge_request_templates/Default.md`)**: Documented plain-English SSDLC engineering requirements—fail-closed security invariants, anti-relaxation rules, the 4-pillar test standard, Python 3.11+ AST parity, hash-locked lockfiles, and `scripts/check_release_drift.py`—paired with matching GitHub Pull Request and GitLab Merge Request checklists.

- **Glama MCP Quality & Maintenance Badge (`README.md`, `plugins/vpp-mcp/README.md`)**: Added the Glama MCP server score badge (`badges/score.svg`) to the project README and `vpp-mcp` plugin README so operators and IDE users can inspect live MCP server quality and maintenance status at a glance.
- **Shared Transactional Deferral Engine & Hardened HTTP Base (`src/vulnparse_pin/core/deferral_tx.py`, `src/vulnparse_pin/utils/http_hardening.py`)**: Extracted unified transactional deferral execution (`execute_transactional_deferral`) and local HTTP security enforcement (`BoundedThreadingHTTPServer`, `HardenedLocalHttpHandlerBase`, `HttpSecurityPolicy`) so `vpp mcp`, `vpp gui`, and `vpp ui` share the exact same atomic YAML + DuckDB rollback and local HTTP protections instead of maintaining duplicate code.
- **Shipped ML Reference Corpus & Quarterly Automated Refresh (`src/vulnparse_pin/resources/models/corpus/`, `src/vulnparse_pin/ml/corpus.py`, `benchmarks/ml/`, `.github/workflows/ml-quarterly-retrain.yml`, `.gitlab-ci.yml`)**:
  - Bundled a compact, verified reference dataset (`170,889` bytes under the `250 KiB` / `256,000`-byte cap; `110` ACI and `96` Pre-KEV records) inside the package so teams can verify and calibrate ML models offline out of the box using `--corpus shipped` on `vpp ml eval|calibrate|train` and inspect `shipped_corpus` health in `vpp ml status`.
  - Added an offline-reproducible public threat-intel corpus harvester (`benchmarks/ml/harvest_corpus.py`), deterministic pure-Python retraining with hard quality, size, and permission gates (`benchmarks/ml/train_models.py`, updated `benchmarks/ml/scorecard.json`), a quarterly GitHub Actions retraining PR workflow (`.github/workflows/ml-quarterly-retrain.yml`), and a self-hosted GitLab CI/CD and scheduled quarterly ML Merge Request pipeline (`.gitlab-ci.yml`).
- **Round 2 Verification Suites (`tests/test_r2_phase1_*_gates.py`, `tests/test_ml_quarterly_corpus_and_pipeline.py`)**: Added 6 regression and contract suites covering core CLI/storage/UI hardening, enrichment and parser safety, ML integrity, pipeline passes, and the shipped ML corpus and quarterly refresh pipelines.

### Changed

- **CLI Ergonomics, Validation & Help Output (`src/vulnparse_pin/cli/args.py`, `src/vulnparse_pin/cli/commands.py`, `src/vulnparse_pin/app/bootstrap.py`)**:
  - Updated `--allow-symlinks-read` help output to accurately display `(default: disabled)` so operators know symlink reads are blocked by default.
  - Made `vpp scan --overlay-mode` and `--presentation` validation symmetric and clearer when `--overlay-mode` is passed without `--presentation`.
  - Added `--assets PATH` support to `vpp ui` (alongside external `--db` and `--decisions` path authorization through `PermFileHandler`) so TUI sessions can inspect inline asset rules and external workspaces safely.
  - Simplified runtime initialization in `initialize_runtime()` to invoke `paths.ensure_dirs()` once cleanly, and allowed `export_to_csv()` (`src/vulnparse_pin/utils/csv_exporter.py`) to accept both `str` and `Path` destinations.
- **Centralized Parser Helpers, Reporting Pass Resolution & Deprecation Guard (`src/vulnparse_pin/parsers/`, `src/vulnparse_pin/utils/markdown_report.py`, `src/vulnparse_pin/utils/webhook_delivery.py`, `src/vulnparse_pin/utils/normalizer.py`)**:
  - Centralized CVSS vector normalization and IP-address helpers in `src/vulnparse_pin/parsers/base_parser.py` for reuse across parsers, and made `coerce_list()` default handling immutable.
  - Updated Markdown reporting (`markdown_report.py`) and webhook delivery (`webhook_delivery.py`) to resolve derived pass results version-tolerantly (`Scoring@3.0`/`2.0`/`1.0` and `TopN@3.0`/`2.0`/`1.0`).
  - Updated deprecated `v1` JSON parser stubs (`nessus_parser.py`, `openvas_parser.py`) to fail cleanly with an explicit `RuntimeError` directing callers to supported streaming XML/SARIF/JSONL/CSV parsers.
- **Shared Deferral Flow, Export Parity, Read-Only Fallbacks, TUI & Simulator Ergonomics (`vpp defer`, `vpp export`, `vpp ui`, `build_simulator_snapshot`)**:
  - `vpp defer` now delegates directly to the shared transactional deferral engine (`core/deferral_tx.py:execute_transactional_deferral()`) so CLI, MCP, GUI, and TUI deferrals follow one consistent rollback path.
  - `vpp export` now accepts `--assets` and `--decisions` and passes the merged `decisions_registry` to `DiffEngine`, matching MCP and GUI export behavior.
  - `--debug-path-policy` now exits cleanly before performing filesystem writes, and read-only subcommands (`export`, `diff`, `simulate`, `verify`, `assets audit`, `intel status`, `ml status`) fall back to packaged defaults with stderr warnings on read-only directories while still failing closed on symlinks or corrupt configs.
  - TUI `DeferralModal` (`vpp ui`) adds optional assumption fields with posture-safe `auto` defaults, strict future UTC expiry validation, and `"inline assets.yaml"` labeling when `--decisions` is unset.
  - `build_simulator_snapshot` now includes zero-finding and 100%-waived assets with sanitized metadata, while `static-simulator` mode hides or disables live-only controls.

### Fixed

- **CLI Subcommand Reliability (`vpp ml`, `vpp intel sync`, `vpp diff`)**:
  - `vpp ml` now supports custom signed `--model` artifact paths (verified via `.sig.json`), `--model-dir` for discovering signed artifacts (`status`) or placing trained/calibrated outputs (`train`/`calibrate`), and read-only `--db` / `--run-id` telemetry in `vpp ml status` (failing closed if an explicit `--db` or `--run-id` is missing).
  - `vpp intel sync` now fails closed with clear errors when `--feed ghsa` or `--feed osv` omits `--ghsa` or `--osv`, when `--feed nvd` is combined with `--no-nvd`, or when an offline GHSA/OSV source fails to load, and `GHSAEnrichmentSource.load_offline()` now discovers lowercase/flat `*.json` advisory snapshots (such as `ghsa_demo.json` and `ghsa_urllib3.json`, refreshing the sanitized validation showcase `CVE-2023-43804` `pre_kev_score` from `0.9542` to `0.9704`) while rejecting empty or non-advisory JSON directories.
  - `vpp diff --fail-on p1|p2` now catches non-implicit invalidated deferrals whose active target tier reaches `P1` (or `P1`/`P2` for `p2`) even when suppressed in the baseline run, and `resolve_run_ids()` rejects implicit baseline resolution when `target_run_id` is the oldest recorded run lacking a preceding baseline (preventing inverted newest-to-oldest diffs while preserving explicit same-run zero-delta comparisons).
- **DuckDB Storage, Enrichment Caches, Scoring & Triage Parity (`src/vulnparse_pin/storage/`, `src/vulnparse_pin/utils/`, `src/vulnparse_pin/core/`)**:
  - Fixed DuckDB re-ingestion of existing assets with zero new findings and deduplicated batches before `ON CONFLICT DO UPDATE` so multi-scanner re-ingests never hit duplicate-key errors.
  - Fixed `FeedSpec.ttl_hours` property recursion (`src/vulnparse_pin/core/classes/dataclass.py`) and made `FeedCacheManager.is_fresh()` fail closed on naive or future-dated timestamps.
  - Added thread-safe SQLite/signature locking in `NVDFeedCache` so concurrent lookups/writes cannot race cache verification.
  - Added `NaN`/`Inf` rejection and `_memo_lock` thread safety in `ScoringPass` (plus `risk_score` consistency in `ScoringV3Pass`), parity between sequential and worker evaluation of `ip_is_private_no_public_ports` in `TopNPass`, and finite-number validation across triage semantics, calibration metrics, and Pre-KEV scoring.
- **Parsers, Reports, Workbench UI & Drift Gate (`src/vulnparse_pin/parsers/`, `src/vulnparse_pin/reporting/`, `src/vulnparse_pin/ui/`, `src/vulnparse_pin/mcp/`, `scripts/check_release_drift.py`)**:
  - Fixed `BaseParser._smart_chunk_lines()` handling of oversized first lines and whitespace, added the `"openvas:No_SigID"` fallback when OpenVAS OIDs are absent, and added a fail-closed per-host pending buffer cap in `QualysXMLParser`.
  - Split percentage vs. ratio formatting into explicit `_fmt_pct` and `_fmt_ratio_pct` helpers so reports display accurate percentages without double-scaling.
  - Fixed TUI (`vpp ui`) `#remediation-table` row highlighting and unavailable-state handling, and updated the shared 7-tab workbench (`ui_app.py`) with `Prev`/`Next` Findings pagination (`100` per page), `P1`+`P1B` priority filter alignment, and preserved `Diff & Drift` run selectors across reloads.
  - Enforced strict `-rcN` pre-release changelog parity in `scripts/check_release_drift.py` (rejecting stable headings or compare links when `__version__` is a pre-release).
- **Identity, Schema, Workbench, SSVC & Parser Reliability (`core/id.py`, `inventory_compiler.py`, `config.schema.json`, `storage/`, `ui_app.py`, `parsers/`)**:
  - Updated OCI image normalization (`core/id.py`) to preserve single-segment digest references (`nginx@sha256:...`) and strip URL userinfo idempotently; `inventory_compiler.py` now indexes normalized non-glob `uris`, `images`, and `repos` during `--merge`.
  - Updated `config.schema.json` `profile` enum to accept canonical `"bod-26-04"`, wired `VppDatabase.query_findings_page()` to forward `decision_status`, and defaulted unconfigured YAML paths inside `workspace_root` when `--workspace-root` is set.
  - Reset run-scoped arrays on workbench UI run switches using a monotonic sequence guard, updated SSVC lookups to strip `signal:`/`capability:`/`chain:` prefixes and resolve `"ACI@3.0"`, and restored CSV `field_size_limit` cleanly alongside a `seekable()` guard.

### Security

- **Filesystem, Symlink & Permission Hardening (`src/vulnparse_pin/io/pfhandler.py`, `src/vulnparse_pin/core/apppaths.py`, `src/vulnparse_pin/core/config_source.py`, `src/vulnparse_pin/core/assets_context.py`)**:
  - Updated `PermFileHandler` to raise `FilePathError` consistently on symlink loops (`ELOOP`) and enforce `stat.S_ISREG` regular-file checks (blocking FIFOs and device nodes) even when `--allow-symlinks-read` is enabled.
  - Hardened `AppPaths.ensure_dirs()` and `ConfigSource.ensure_files()` with symlink-component rejection and atomic `0o600` file creation under restricted umask.
  - Fixed `atomic_write_yaml_bytes()` so an explicit `file_mode=0o000` is preserved rather than coerced to `0o600`.
- **Threat-Intel Policy, Redirects & Path Traversal Guards (`src/vulnparse_pin/app/io_resolution.py`, `src/vulnparse_pin/utils/feed_cache.py`)**:
  - Unified offline and HTTPS feed-override URL validation (`validate_feed_override_url_policy`) across v1 and v2 CLI paths so `--offline` consistently rejects remote HTTP/HTTPS feed overrides.
  - Added strict GHSA advisory ID path-traversal validation, `allow_redirects=False` enforcement, and cross-origin redirect header stripping (`Authorization`, `Cookie`, etc.) in `feed_cache.py`.
- **Workspace Confinement, Pre-Dispatch HTTP Security & Webhook Authorization (`src/vulnparse_pin/mcp/`, `src/vulnparse_pin/ui/gui_server.py`, `src/vulnparse_pin/utils/http_hardening.py`, `src/vulnparse_pin/app/output.py`)**:
  - Configured `--workspace-root` in both `vpp mcp` and `vpp gui` to enable read confinement by default (`enforce_root_read=True`), confining file reads and writes strictly to `[workspace_root]`.
  - Moved `_enforce_security()` pre-dispatch validation ahead of method routing across all HTTP verbs in `HardenedLocalHttpHandlerBase`, returning uniform JSON `405`/`503` responses with `Server: VulnParse-Pin` (suppressing default server banners).
  - Authorized `--output-runmanifest` paths through `PermFileHandler` before webhook delivery so invalid or disallowed manifest paths fail closed before outbound requests are sent.
- **Supply-Chain & Homebrew Source-Build Hardening (`MANIFEST.in`, `packaging/Formula/vulnparse-pin.rb.tmpl`, `scripts/check_release_drift.py`)**:
  - Bundled `packaging/requirements-build.txt` and `packaging/requirements-ui.txt` in `MANIFEST.in` and updated the Homebrew Formula template to run hash-locked `--no-isolation` wheel builds, `--require-hashes --only-binary=:all:` dependency installs, and SHA-256-pinned `--no-index --no-deps` local wheel installation during source fallback builds.
  - Expanded Gate 5 in `scripts/check_release_drift.py` to audit Homebrew Formula and `packaging/*.py` supply-chain commands plus top-level workflow `permissions:` blocks across `.github/workflows/*.yml`.
- **CLI Input Validation, ML Integrity, Enrichment & Storage Umask Hardening (`cli/args.py`, `ml/`, `utils/`, `parsers/`, `storage/`, `packaging/generate_cli_assets.py`)**:
  - Empty or whitespace-only values for `--ghsa`, `--osv`, and `--nvd`/`--nvd-source` now fail closed with exit code `2`; `packaging/generate_cli_assets.py` tightens `_is_path_option` detection.
  - Enforced unconditional primary `onnx_sha256` pinning and in-memory ONNX byte loading in `ml/registry.py`, colon-free text feature namespace isolation in `ml/distilled.py`, `offensive_confidence` separation alongside classifier `confidence`, and non-bool finite float checks across ML, scoring, triage, remediation, CVE selection, webhooks, canonical JSON, SARIF, Nuclei, and OpenVAS.
  - Added zero-header ZIP bomb protection and OSV orphan index pruning, plus atomic `0o600` `.sig.json`, webhook spool, and DuckDB commit umask hardening.

## [2.1.1] - 2026-12-05 Supply-Chain Hash Locking, Parser Fuzzing, RPM 4.18+ Signing & Security Hardening

### Added

- **Coverage-Guided Parser Fuzzing Harness (`fuzz/`, `tests/test_fuzz_parsers.py`)**: Added an Atheris coverage-guided fuzzing harness (`fuzz/fuzz_parsers.py`), an Atheris-free offline target module (`fuzz/targets.py`), and a 4-pillar test suite (`tests/test_fuzz_parsers.py`) exercising XML prolog/entity guards, `SchemaDetector`, and all 5 primary streaming parsers over bounded 64 KiB payloads inside isolated temporary directories with zero network I/O and strict propagation of programming errors (`KeyError`, `IndexError`, `RecursionError`).
- **Standalone Container Runtime Requirements (`examples/deploy/requirements-runtime.txt`)**: Shipped a standalone SHA-256 hash-locked runtime requirements file alongside `examples/deploy/Dockerfile` for PyPI and offline wheelhouse image builds without cloning the repository tree.
- **Zero-Drift Gate & Non-Prod Release Rehearsal Pipeline (`scripts/check_release_drift.py`, `.github/workflows/release-rehearsal.yml`, `.github/workflows/release.yml`)**: Added a stdlib-only single-source drift gate (`scripts/check_release_drift.py`) verifying version, changelog, lockfile, `.dockerignore`, workflow, and documentation parity, plus an automatic zero-secret non-prod replica workflow (`.github/workflows/release-rehearsal.yml`) and pre-publish `-rcN` rehearsal steps in `release.yml` exercising ephemeral-GPG APT/RPM signing, Homebrew formula syntax checking (`ruby -c`), offline `examples/deploy/Dockerfile` smoke testing, and strict MkDocs builds before merging or cutting stable tags.

### Fixed

- **RPM 4.18+ Package Signing (`packaging/build_pkg_repos.py`)**: Replaced the legacy `%__gpg_sign_cmd` override (`%{__plaintext_filename}`) in `EphemeralGPGSigner.sign_rpm_package()` with RPM's native `_gpg_sign_cmd_extra_args`, `_gpg_path`, `_gpg_digest_algo`, and `gpg-agent.conf` `allow-loopback-pinentry` settings so `rpmsign --addsign` succeeds across RPM 4.18+ (`ubuntu-24.04` and Debian Bookworm) to publish signed RPM repositories to Cloudflare R2.
- **Un-Mocked RPM Signing CI Gate (`.github/workflows/ci.yml`, `.github/workflows/release.yml`, `tests/test_packaging_repos_and_homebrew.py`, `tests/test_packaging_cli_and_linux.py`)**: Installed `rpm` and `createrepo-c` in the CI and release test-matrix environments, added end-to-end `rpmbuild` + `rpmsign` + `rpmkeys` + `createrepo_c` tests covering both padded and unpadded (`__gpg_reserved_space 0`) RPMs plus tampered-signature and foreign-key rejections, and replaced hardcoded `"2.1.0"` CLI version assertions with dynamic `__version__` parity checks.
- **macOS Signed System Volume Root Symlinks (`src/vulnparse_pin/io/pfhandler.py`, `src/vulnparse_pin/storage/db.py`)**: Permitted Apple's three root-owned immutable SSV root symlinks (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc`) on macOS (`darwin`) while preserving strict symlink rejection for all other segments and child paths.

### Security

- **100% Hash-Locked Dependencies & Isolated Builds (`packaging/requirements-{build,ci,core,docs,runtime,sbom,ui}.txt`, `.github/workflows/{ci,release,docs-pages}.yml`, `packaging/build_linux_pkg.py`)**: Locked all CI, release, docs, SBOM, Linux packaging, and container installations to SHA-256 hash-verified binary wheels (`--require-hashes --only-binary=:all:`), enforced `--no-isolation` with local wheel SHA-256 verification on `python -m build`, pinned multi-arch `@sha256:` digests on `ubuntu:22.04` and `rockylinux:9` smoke-test containers, and passed `release-requirements` artifacts cleanly to `finalize-release`.
- **Container Build Verification & Secret Exclusions (`Dockerfile`, `examples/deploy/Dockerfile`, `.dockerignore`)**: Hardened `examples/deploy/Dockerfile` to require `--build-arg VPP_PYPI_SHA256=<64-hex>` (failing closed if omitted or malformed), validate offline wheel PEP 440 versions against `VPP_PYPI_VERSION`, and run the Stage-1 `HeaderParser` zero-copyleft and `Apache-2.0` audit alongside the root `Dockerfile` (`/tmp/build-venv` with `--require-hashes` and `--no-isolation`). Excluded `fuzz/` and added trailing `.env*`, `.vpp*.db*`, and key/certificate re-exclusions after `!wheelhouse/` and `!examples/deploy/` in `.dockerignore`.
- **Least-Privilege Checkouts & PyPI Prerelease Gate (`.github/workflows/{ci,release,docs-pages,codeql,scorecard}.yml`)**: Added `persist-credentials: false` to every `actions/checkout` step across all workflows, added explicit `permissions: contents: read` on `docs-pages.yml` `build`, and gated `publish-pypi` on `is_prerelease != 'true'` so prerelease tags never publish to PyPI.
- **RPM Signing Environment & Macro Safety (`packaging/build_pkg_repos.py`)**: Updated `EphemeralGPGSigner` to cache `gpg`, `gpgconf`, `rpmsign`, `rpmkeys`, and `rpm` paths at `__enter__`, fall back to `/tmp` when `TMPDIR` exceeds 50 bytes or contains unsafe characters, set `TMPDIR` to the isolated `0o700` `GNUPGHOME`, and validate `GNUPGHOME` and temporary passphrase file paths against `^[A-Za-z0-9._/+-]+\Z` before RPM macro expansion.
- **SARIF 512-Level JSON Nesting Guard (`src/vulnparse_pin/parsers/sarif_parser.py`)**: Added an iterative 512-level JSON nesting depth check (`_MAX_JSON_NESTING_DEPTH = 512`) and converted `RecursionError` to `ValueError` so deeply nested SARIF payloads fail closed deterministically across Python versions.

## [2.1.0] - 2026-12-05 Agentic MCP Server, Explainable Offline ML, Remediation@1.0, Inventory Compilers, Local Browser GUI & Distro Packaging

### Added

- **Zero-Dependency Local Browser GUI (`src/vulnparse_pin/ui/gui_server.py`, `vpp gui`, `vpp demo --gui`) & Unified 3-Mode Workbench (`mcp/ui_app.py`)**:
  - Added core-install localhost browser workbench (`127.0.0.1:8787`, zero Node/Electron/CDN dependencies) backed by `.vpp.db` in read-only mode by default (`--allow-write` unlocks audited deferral recording and Shadow-IT rule promotion, logging hash-chained `GUI_DEFERRAL_RECORDED` and `GUI_ASSET_RULE_PROMOTED` ledger events).
  - Unified `ui://vpp/workbench.html` into a 3-mode (`mode="mcp" | "loopback" | "static-simulator"`), 7-tab (`Overview`, `What-If Simulator`, `Findings & Trace`, `Assets & Shadow IT`, `Deferrals & Waivers`, `Diff & Drift`, `Exports & Proof`) zero-CDN HTML workbench with inline governance status badges (`DEFERRED`, `ACCEPTED`, `MITIGATED`, `INVALIDATED WAIVER`) and a dedicated `Deferrals & Waivers` registry view.
- **Automated `assets.yaml` Inventory Compilers, Drift Audit & Shadow Bootstrap (`src/vulnparse_pin/core/inventory_compiler.py`, `vpp assets`)**:
  - Added `vpp assets compile` (`--source auto|netbox-json|netbox-csv|aws-ec2|gcp-compute|azure-vm|csv|nmap-xml`, repeatable `--column-map FIELD=HEADER`, `--include-inactive`, `--default-private-exposure`, idempotent `--merge` preserving manually pinned criticality/exposure/owner fields unless `--overwrite-pinned`), keeping private-only cloud/CMDB `internet_facing` honestly `null` by default.
  - Added `vpp assets audit` (`--fail-on none|shadow|stale-rules|any`, `--output-md`, `--json`) and `vpp assets bootstrap` (`--all-assets`, `--merge`) to eliminate manual YAML drift and surface Shadow IT.
- **Minimum-Patch-Set Optimizer (`Remediation@1.0`), Counterfactual CLI (`vpp simulate`) & Standalone Simulator HTML (`core/passes/Remediation/`, `reporting/`)**:
  - Added lazy-greedy weighted set-cover `RemediationPass` (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`) wired into `run_v2_duckdb_pipeline()` and persisted in DuckDB tables `remediation_actions` and `remediation_action_findings` (expanding `.vpp.db` to 14 tables).
  - Added `vpp simulate` CLI and upgraded `vpp_simulate_remediation` with multi-selector filtering (`--action-id`, `--top`, `--action-type`, `--target`) and goal-seeking solvers (`--goal clear-kev|clear-p1|clear-3day|clear-pre-kev|risk-pct`, `--target-risk-pct`), QBR Markdown/JSON outputs (`--output-md`, `--output-json`, `--json`), and standalone zero-CDN `simulator-html` (`--output-html`, `vpp export --format simulator-html`, and `remediation_simulator.html` in `vpp demo`), alongside `vpp ui` `a` Remediation Plan panel and `vpp export --format remediation-json|remediation-md`.
- **Agentic MCP Server & SEP-1865 Workbench (`src/vulnparse_pin/mcp/`, `vpp mcp`)**:
  - Added pure-Python JSON-RPC 2.0 MCP server (`stdio` default and fail-closed `streamable-http` binding `127.0.0.1:8765` by default) opening `.vpp.db` read-only (`read_only=True`) with zero core runtime dependencies and optional `mcp = ["mcp>=1.6.0"]` extra.
  - Added 7 read-only tools (`vpp_run_overview`, `vpp_query_findings`, `vpp_explain_finding`, `vpp_remediation_plan`, `vpp_simulate_remediation`, `vpp_diff_and_drift`, `vpp_verify_manifest`) plus 3 opt-in `--allow-write` tools (`vpp_scan_and_diff`, `vpp_propose_deferral`, `vpp_export_dossier`).
  - Added zero-CDN SEP-1865 MCP Apps UI resource (`ui://vpp/workbench.html`, `text/html;profile=mcp-app`) with strict CSP (`connectDomains: []`, `resourceDomains: []`) and turn-key plugin bundle `plugins/vpp-mcp/`.
- **Explainable Offline ML, `ACI@3.0` & Pre-KEV Breakout Detector (`src/vulnparse_pin/ml/`, `benchmarks/ml/`, `vpp ml`)**:
  - Added `< 2 MB` signed distilled core JSON weights (`src/vulnparse_pin/resources/models/aci_v3_core.json`, `pre_kev_v1_core.json`, `.sig.json`) verified fail-closed via SHA-256 and `VP_MODEL_HMAC_KEY`, plus optional `[ml]` (`onnxruntime>=1.20.0`, MIT) and `[ml-train]` (`scikit-learn>=1.5.0`, BSD-3-Clause) extras.
  - Added `ml` policy (`off | shadow | active`, defaulting to `shadow` for 100% numeric compatibility with `v2.0.x`), CLI `--ml-mode`, `ACI@3.0` top-K signed attributions in `score_trace["ml_aci"]`, bounded active uplift (`max_aci_uplift: 1.25`) strictly subordinated to KEV `P1` / `BOD 26-04` / `static_sast_p1_cap`, and `RunManifest` `ml_governance` (`model_hashes`) sealing.
  - Added 90-day `epss_history` velocity tracking in `epss_cache.sqlite3` (`epss_delta_7d`, `epss_delta_30d`, `epss_slope`), `PreKEVModel` breakout alerts (`pre_kev_threshold: 0.65`), `vpp diff --fail-on pre-kev`, TUI `b` Pre-KEV filter, and `vpp ml status|eval|calibrate|train` CLI subcommand + `benchmarks/ml/train_models.py` scorecard.
- **Native Linux `.deb` / `.rpm` Packages & GPG-Signed APT / RPM Repositories (`packaging/`)**:
  - Added universal self-contained `.deb` (`amd64`, `arm64`) and `.rpm` (`x86_64`, `aarch64`) packaging (`packaging/build_linux_pkg.py`, `packaging/nfpm.yaml.tmpl`, `packaging/python_standalone.json`) bundling relocatable CPython `3.12.16` + `[ui]` (`textual`) under `/opt/vulnparse-pin`, `/usr/bin/vpp` and `/usr/bin/vulnparse-pin` POSIX wrappers, and `LICENSE`/`NOTICE` docs with zero system Python required.
  - Added pure-stdlib GPG-signed APT (`https://pkg.vulnparse-pin.com/apt`, `stable main`) and DNF/RPM (`https://pkg.vulnparse-pin.com/rpm`) repository generation (`packaging/build_pkg_repos.py`), public signing key export (`https://pkg.vulnparse-pin.com/gpg.key`), and atomic Cloudflare R2 publishing (`packaging/r2_sync.py`), alongside direct `.deb`/`.rpm` assets and `SHA256SUMS.asc` on GitHub Releases.
- **Homebrew Tap & Precompiled Bottles (`packaging/build_homebrew_bottle.py`, `packaging/Formula/vulnparse-pin.rb.tmpl`)**:
  - Added `QT-Ashley/homebrew-tap-vpp` formula generation (`brew install qt-ashley/tap-vpp/vulnparse-pin`) with CI-built precompiled bottles for `arm64_sequoia`, `x86_64_linux`, and `arm64_linux` hosted on GitHub Releases, depending on `python@3.12` and bundling `[ui]` (`textual`).
- **Build-Time Man Pages & Shell Completions (`packaging/generate_cli_assets.py`)**:
  - Added pure-stdlib CLI parser introspection generating `vpp.1` and `vulnparse-pin.1` man pages plus `bash`, `zsh`, and `fish` completions for `.deb`, `.rpm`, and Homebrew packages.

### Security

- **Phase 1 Defense-in-Depth Hardening (`SEC-01..SEC-10`, `ADJ-01..ADJ-03` across `mcp/`, `ui/gui_server.py`, `core/assets_context.py`, `core/inventory_compiler.py`, `cli/args.py`, `io/pfhandler.py`, `storage/`, `utils/`, `reporting/`)**:
  - **HTTP/MCP/GUI Transport & Smuggling Guards (`SEC-01..SEC-03`, `ADJ-02`)**: Rejected `Transfer-Encoding` (`501` + `Connection: close`), duplicate `Host` / `Content-Length` / `X-VPP-CSRF` headers (`400`), non-JSON `Content-Type` (`415`), body headers on `GET` (`400`), portless/non-ASCII `Host` headers (`403`), and stalled partial bodies (`408`); enforced 256-bit `X-VPP-CSRF` token validation, strict CSP (`frame-ancestors 'none'`, zero `http://`/`https://` references, no `innerHTML`, `Object.create(null)` prototype-pollution guards, CSS `url()` blocking), JSON-RPC batch (`<= 64`) and recursion caps, and sanitized `-32603` errors.
  - **MCP, Inventory & Decision File Integrity (`SEC-04..SEC-07`, `ADJ-03`)**: Refused protected overwrites (`.vpp.db`, `decisions.yaml`, `config.yaml`) and symlinked `--decisions` / `--assets` / SQLite caches fail-closed; used collision-resistant deterministic decision IDs; enforced `criticality: null`, whitespace-only ID rejection, NaN/Inf rejection, and strict JSON (`allow_nan=False`) plus chunked `>500` `action_id` simulation queries (`SEC-08`) and safe `--version` / `-- scan` CLI parsing (`SEC-09`).
  - **Path, SSRF & Cache Hardening**: Enforced `0o000..0o777` `parse_mode` bounds; confined `vpp verify` outputs to `base_dir` (`allow_relocated` + `O_NOFOLLOW` regular-file FD checks + JSON type guards); unified NAT64/6to4/Teredo/CGNAT SSRF checks, fail-closed DNS pinning, and `getpeername()` validation in webhook delivery; passed active `config_bundle`/`app_paths` into `VppApp` deferrals; hardened `:memory:` `read_only=True` DB guards; and ordered `os.lstat` (`S_ISLNK`/`S_IWOTH`) checks before `os.chmod(0o600)` inside `_UMASK_LOCK` across NVD, EPSS, KEV, GHSA, and OSV SQLite caches.
- **MCP & ML Fail-Closed Controls (`mcp/server.py`, `mcp/tools.py`, `ml/registry.py`)**: Enforced `--auth-token-env` (min 16 chars, constant-time `hmac.compare_digest`) before non-loopback HTTP startup, strict `Host`/`Origin` DNS-rebinding rejection, `4 MiB` HTTP payload limit (`413`), `PermFileHandler` confinement on MCP writes/exports, mandatory falsifiable `assumptions` + future `expires_at` + hash-chained `MCP_DEFERRAL_PROPOSED` ledger audit on `vpp_propose_deferral`, and `MAX_MODEL_ARTIFACT_BYTES` (`2 MiB`) / symlink / `VP_MODEL_HMAC_KEY` fail-closed verification on ML weights.
- **Release Pipeline, CI & Container Supply-Chain Hardening (`.github/workflows/release.yml`, `.github/workflows/ci.yml`, `.gitignore`, `Dockerfile`)**:
  - Pinned all workflow `uses:` actions to 40-character commit SHAs with minimal job permissions; switched `release.yml` to input-free tag-only `workflow_dispatch: {}`, rejected `refs/heads/v*` branch spoofs pre-checkout (`github.ref_type == "tag"` and `refs/tags/${REF_NAME}`), pinned all 8 checkouts to immutable `${{ github.sha }}`, tag-gated all 9 downstream jobs on `startsWith(github.ref, 'refs/tags/v')` without `workflow_dispatch` bypasses (plus `is_prerelease != 'true'` on `publish-pkg-repos` and `publish-homebrew-tap`), unconditionally verified `HEAD == github.sha == TAG_SHA` on `main` via `git ls-remote`, and passed context values via `env:` bindings to eliminate expression injection, CodeQL cache poisoning, and tag-TOCTOU swaps.
  - Aligned `ci.yml` and `release.yml` Python 3.11–3.14 test matrices on `groff-base`/`gnupg`/`zstd` plus `.[dev,ui,mcp,sbom]` (with `zstd` in `publish-pkg-repos`), restored `.gitignore` tracking for `plugins/vpp-mcp/*.json` (`plugin.json`, `mcp_config.json`, `.mcp.json`) and `benchmarks/ml/scorecard.json` as `0o644` static assets (with post-negation secret/DB re-ignores), and added Python 3.11–3.14 compatibility fixes (`scripts/generate_validation_showcase.py`, `packaging/build_pkg_repos.py` Zstd handling) enforced by `tests/test_cicd_codeql_and_py311_gates.py`.
  - Restricted PEP 639 `METADATA` copyleft checks to headers only, added `[ui,mcp]` CycloneDX SBOM copyleft gates across `ci.yml` and `release.yml`, gated publishing (`publish-pypi`, `publish-ghcr`, `publish-pkg-repos`, `publish-homebrew-tap`) behind `finalize-release`, signed `SHA256SUMS` inside an ephemeral `0o700` `GNUPGHOME` with `gpg --verify` and `actions/attest-build-provenance`, and pinned `Dockerfile` `python:3.12-slim@sha256:...` base images with fail-closed `PIP_NO_INDEX=1` (requiring `PIP_FIND_LINKS`).
- **Distro Packaging, GPG Signing, R2 Sync & CLI/GHSA Hardening (`packaging/`, `cli/args.py`, `cli/commands.py`, `utils/ghsa_enrichment.py`)**:
  - Enforced SHA-256 verified HTTPS-only downloads for `python-build-standalone` `3.12.16` and `nfpm` `2.49.0`, fail-closed `safe_extract_tar_gz` archive extraction (rejecting traversal, multi-hop/cyclic symlinks, escaping hardlinks, devices, FIFOs, and setuid/setgid bits), and RFC 822 `HeaderParser` zero-copyleft metadata audits.
  - Hardened repository signing (`EphemeralGPGSigner` with `0o700` `GNUPGHOME`, `--passphrase-fd 0`, `gpgconf --kill gpg-agent`, and `gpg --verify`), two-phase atomic SigV4 Cloudflare R2 sync (`TLS 1.3` and XML DOCTYPE/ENTITY rejection), and isolated `python3.12 -I` Homebrew bottle launchers.
  - Hardened CLI argument and GHSA path handling: deferred symlink validation to `PermFileHandler` via `os.lstat` (`args.py` and `vpp diff` in `commands.py`), restricted `--debug-path-policy` and legacy rewrites to pre-`--` tokens, rejected hex/sign/underscore inputs in `parse_mode` while preserving `0o000` in `commands.py` and displaying octal defaults in `--help`, lazy-imported webhook URL validation for stdlib-only parser introspection, re-raised `FilePathError` fail-closed on symlinked `--ghsa` directories, and permitted root-owned Darwin Signed System Volume (`/var`, `/tmp`, `/etc` -> `/private/*`) symlinks in `PermFileHandler` and `storage.db` while preserving per-segment child `os.lstat` checks.

## [2.0.1] - 2026-11-30 Security, Operational, UX & Scale Hardening

### Security

- **Webhook SSRF, DNS Rebinding & Secret Redaction (`core/config_validator.py`, `utils/webhook_delivery.py`)**: Blocked non-global IP targets (catching CGNAT `100.64.0.0/10`, NAT64/6to4/Teredo, IPv4-mapped IPv6 `::ffff:127.0.0.1` / `::ffff:169.254.169.254`, `0.0.0.0`, multicast, and octal/hex/int IPv4 literals) and empty userinfo (`https://:@host`); eliminated DNS-rebinding TOCTOU and proxy bypass (`session.trust_env = False` + `_PinnedIPHTTPSAdapter` with `fail_on_dns_error=True`), rejected 3xx redirects, enforced `0o700` spool dir / `0o600` spool files, and redacted URL credentials/query secrets from logs, ledger events, and spool files.
- **XML Prolog, Decompression Bombs & Cache Tampering (`parsers/_xml_security.py`, `utils/feed_cache.py`, `utils/nvdcacher.py`, `utils/enricher.py`, `utils/osv_enrichment.py`)**: Blocked whitespace-padded `<!   DOCTYPE` / `<!   ENTITY` prolog bypasses and `<!-- ]> -->` comment spoofing inside DOCTYPE internal subsets, with shared BOM/leading-whitespace handling for UTF-16/UTF-32 XML; enforced `ensure_feed_checksum(..., allow_regen=False)` in `_verify_cached_nvd_feed` so deleted sidecars fail closed; added `BoundedDecompressStream` (2 GiB cap) for local `.json.gz` NVD/KEV feeds and live streaming ratio checks against spoofed OSV `ZipInfo` bomb headers.
- **Filesystem, Canonical Identity & UI/Report Sanitization (`io/pfhandler.py`, `core/id.py`, `ui/app.py`, `reporting/`, `utils/csv_exporter.py`)**: Enforced POSIX `O_NOFOLLOW`/`fstat`/`fchmod` in `PermFileHandler`, NUL-byte rejection, and dangling symlink checks; stripped `userinfo@`/`?query`/`#fragment` secrets and normalized `[::1]:port` / IDN Punycode hosts in `core/id.py`; fixed Rich `MarkupError` crashes (`Text(...)` cells + `markup=False`) and ANSI/OSC/C0/C1 injection in `vpp ui`; tightened `DeferralModal` empty-finding asset default (`""` instead of `"*"`); added Jinja `finalize=_jinja_finalize` control stripping, `md_escape`/`inline_code_escape` coverage, and recursive `os.walk(..., followlinks=False)` symlink rejection in `_validate_template_dir`; expanded CSV sanitization to cover `\x0c`, C1 controls, ANSI CSI/OSC, `\u2028`/`\u2029`/`\x85`, and zero-width/BOM formula prefixes.

### Fixed

- **Cold-Cache `vpp diff --re-enrich` & Relocated `RunManifest` Verification (`cli/commands.py`, `core/diff_engine.py`, `utils/runmanifest.py`, `app/output.py`, `core/schemas/runManifest.schema.json`)**: Preserved stored `enrichment_snapshots` when local caches are absent during `vpp diff --re-enrich` so stale deferrals remain `deferred_invalidated` on fresh hosts/`vpp demo` DBs; failed closed on unparseable `expires_at`; recorded `outputs_rel` alongside `outputs` and added `verify_runmanifest_outputs(..., allow_relocated=True)` + schema validation so relocated `vpp verify` bundles verify cleanly while rejecting `..` traversal, symlinks, malformed `outputs_rel`, and bool-spoofed `seq`.
- **DuckDB Storage, Cross-Scanner Dedup, Scoring & Triage (`storage/repositories.py`, `storage/db.py`, `core/assets_context.py`, `utils/cvss_utils.py`, `core/passes/`, `app/enrichment.py`, `utils/webhook_delivery.py`)**: Fixed `_merge_unique_strs` empty-list drops and removed `initial_source_sig` skips across same-plugin multi-port findings; moved `ensure_run` inside atomic ingestion transactions; guarded malformed URIs/images, whitespace-only `asset_id`, inline YAML comments in `upsert_decision`, and `[0.0, 10.0]` CVSS provenance fallbacks; preserved `P1B` tier in TopN & webhooks (with top-200 webhook slice avoiding `max_payload_bytes` overflow) and stored `None` instead of `"false"` for non-KEV `kev_ransomware`.
- **Parsers, CLI/TUI Ergonomics & Example Workflows (`parsers/`, `main.py`, `cli/args.py`, `cli/commands.py`, `ui/app.py`, `examples/`, `documentation/docs/Usage.md`)**: Added CP1252/NUL/`443/tcp` handling in Nessus/Qualys CSVs, 8 MiB line caps + `degraded_input` propagation in `NucleiJSONLParser`, and `null` artifact index preservation in `SarifParser`; guarded `vpp ui` against 0-byte/corrupt/locked DBs and malformed `--decisions` YAML, compacted `DeferralModal` for `80x24` viewports, handled `BrokenPipeError` cleanly on `vpp --help`, rolled back orphaned runs on failed `--baseline-run-id`, suppressed spurious NVD warnings on `vpp intel status --json`, honored `--debug-path-policy` across all 8 subcommands, aligned `Usage.md` `vpp diff --profile` default (`None`), and fixed cold 1-run / exit-2 drift handling in `examples/ci/` and `examples/workflows/*.sh`.

### Performance

- **Vectorized 500k DuckDB Scoring (`core/passes/Scoring/scoringPass.py`)**: Grouped distinct finding signatures in `ScoringV3Pass._run_duckdb` (`> 10,000` rows) via temporary staging tables (`_stg_distinct_sigs` / `_stg_scored_sigs`) with `IS NOT DISTINCT FROM` joins and SQL per-asset aggregation, cutting the 500k scoring benchmark from `~4.0s` to `~0.65s` with exact `populate_derived` parity.

## [2.0.0] - 2026-11-25 Apache-2.0, DuckDB Workspace, Streaming Parsers, BOD 26-04, Diff Engine & TUI

### Licensing & Supply-Chain Cut

- **Apache-2.0 Forward Relicense**: Relicensed `v2.0.0+` under the **Apache License, Version 2.0** (`LICENSE`, root `NOTICE`, `SPDX-License-Identifier: Apache-2.0` headers across `src/`, `tests/`, and `benchmarks/`). Historical `v1.0.0–v1.2.2` releases remain under `AGPL-3.0-or-later`.
- **PEP 639 Packaging**: Upgraded `[build-system]` to `setuptools>=77.0.3` with `license = "Apache-2.0"`, `license-files = ["LICENSE", "NOTICE"]`, `src/vulnparse_pin/py.typed` (PEP 561), dual `vpp` / `vulnparse-pin` entrypoints, and optional `[ui]` extra (`textual>=2.1.0`) keeping core CI/headless installs lightweight.
- **Copyleft & Legacy Dependency Removal**:
  - Replaced LGPL-3.0-or-later `cvss` dependency with a clean-room Apache-2.0 CVSS v2.0 / v3.x / v4.0 base-score calculator (`src/vulnparse_pin/utils/cvss_utils.py`) incorporating FIRST.ORG BSD-2-Clause v4.0 macrovector lookup data (attributed in `NOTICE`).
  - Removed `defusedxml` across all XML parsers and passes in favor of hardened streaming `lxml`.
  - Retired PyInstaller `--onefile` standalone binary workflow (`re_build.yml`) in favor of PEP 639 wheels/sdists, SLSA build provenance (`actions/attest-build-provenance`), and isolated-wheel CycloneDX SBOM verification in `.github/workflows/release.yml` (fixing the stale root `sbom.json` and empty-env SBOM bug).
  - Added `.github/workflows/ci.yml` testing Python `3.11–3.14` + Apache-2.0/SPDX license gates on every push and PR; removed unused 11 MB `Lab_test_scaled_5k.nessus`, stray root `__init__.py`, and `.coverage`.

### Added

#### DuckDB Local Workspace & Canonical v2 Identity
- **DuckDB Workspace (`src/vulnparse_pin/storage/`)**: Added `schema.sql` (12 tables: `runs`, `assets`, `asset_aliases`, `findings`, `finding_evidence`, `finding_cves`, `enrichment_snapshots`, `aci_signals`, `scores`, `triage_decisions`, `diff_events`, `ledger_events`), `VppDatabase` (`0o600` POSIX mode, symlink path rejection, clean `.close()`), and `repositories.py` (`ingest_normalized_batches` using DuckDB `appender`, deterministic cross-scanner `(asset_id, primary_cve)` / `(asset_id, nocve_key)` deduplication preserving all `finding_evidence`, parameterized `query_findings_page`, `get_finding_detail`, `get_run_summary_counts`, `get_shadow_assets`, `list_runs`).
- **Canonical v2 Identity (`core/id.py`)**: Added `make_asset_id_v2` (`aid_v2_`), `make_finding_id_v2` (`fid_v2_`), and `canonicalize_target_key` normalizing IPs, FQDNs, URIs, and container images/repos across scanners while preserving `aid_v1_` / `fid_v1_` compatibility.
- **Pattern `assets.yaml` & `decisions.yaml` (`core/assets_context.py`, `core/schemas/{assets,decisions}.schema.json`)**: Implemented Draft 2020-12 validated `AssetContextMatcher` with 5-tier precedence (`alias`/`asset_id` → exact IP/FQDN/URI/image → longest-prefix CIDR → `fnmatchcase` glob → `unmatched_shadow` visibility) and `DecisionsRegistry` evaluating deferral/acceptance assumptions (`expires_at`, `in_kev`, `max_epss`, `max_epss_percentile`, `internet_facing`, `max_cvss`) with comment-preserving `ruamel.yaml` `upsert_decision`.

#### Streaming Parsers & Hardened Ingestion
- **Unified Streaming Contract (`parsers/base_parser.py`)**: Added `NormalizedFindingRecord` and `iter_batches(batch_size=10_000)` across all parsers with single-pass `parse() -> ScanResult` compatibility and clean `cves=[]` (removing `SENTINEL:No_CVE_Listed`).
- **Bounded Format Sniffing & Validation (`core/schema_detector.py`, `utils/validations.py`)**: Single 64 KB head-bytes sniff classifying `xml`, `csv`, `sarif`, `jsonl`, `json`, `unknown`; UTF-8 BOM stripping; `--allow-large` honored up to 50 GiB across validator and all parsers; replaced `json.load()` + `max_nesting=12` cap.
- **Hardened Streaming `lxml` XML (`parsers/_xml_security.py`, `nessusXML_parser.py`, `openvasXML_parser.py`, `qualys_parser.py`, `nmap_parser.py`)**: `lxml.etree.iterparse` (`resolve_entities=False`, `no_network=True`, `load_dtd=False`, `huge_tree=False`) with O(1) sibling pruning and prolog guardrails blocking external DTDs/XXE/Billion Laughs while permitting benign `<!DOCTYPE nmaprun>` / `<!DOCTYPE SCAN>`; full streaming `NmapXMLParser`.
- **New Streaming Scanners (`parsers/sarif_parser.py`, `parsers/nuclei_jsonl_parser.py`)**: Added streaming `ijson` SARIF 2.1.0 parser (`sca_container` for Trivy/Grype/Clair vs `static_sast` for Semgrep/CodeQL/Bandit) and streaming Nuclei JSONL parser (`active_dast`, `high` fidelity).

#### Threat Intelligence v2 & Unified Provenance
- **CVSS v4.0 / v3.x / v2.0 & Authoritative Precedence (`utils/nvdcacher.py`, `utils/enricher.py`)**: Added `cvssMetricV40` selection, `NVD` (`Primary` `nvd@nist.gov`) vs `CNA` (`Secondary`) provenance, and unified `NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing` precedence in both `resolve_cvss_vector` and `cve_analysis`.
- **EPSS v5 & KEV Indexed SQLite Caches (`utils/enricher.py`)**: Parsed `#model_version` / `score_date` headers plus raw `epss` and `percentile` into HMAC-signed `0o600` `epss_cache.sqlite3`, and full KEV metadata (`date_added`, `due_date`, `known_ransomware`, `required_action`) into `kev_cache.sqlite3`.
- **GHSA Package Index & Optional Offline OSV (`utils/ghsa_enrichment.py`, `utils/osv_enrichment.py`)**: Added `ghsa_package_index` PURL warm-lookup table and new `OSVEnrichmentSource` (`osv_cache.sqlite3`, zip-bomb/traversal hardened ZIP & JSON ingestion).
- **DuckDB Enrichment Snapshotter (`app/enrichment.py`)**: Added `populate_enrichment_snapshots()` hydrating only scan-matched CVEs/PURLs and persisting feed provenance metadata on `runs`.

#### Dual-Track Scoring, ACI@2.0, BOD 26-04 SSVC & Scan-Over-Scan Diff
- **Dual-Track `Scoring@3.0` (`core/passes/Scoring/scoringPass.py`)**: Vectorized DuckDB scoring across Track A (`cve_threat`, monotonic EPSS v5 piecewise breakpoints, non-double-counted KEV + verified exploit) and Track B (`exposure_weakness`), weighted by `detection_mode` Signal Reliability (`credentialed_host`/`active_dast` `1.0`, `sca_container` `0.90`, `uncredentialed_banner` `0.85`, `static_sast` `0.55`), with rich `score_trace_json`.
- **Upgraded `ACI@2.0`, `Triage@2.0`, `TopN@2.0`, `Summary@2.0` (`core/passes/`)**: Default-enabled `ACIV2Pass` batch-streaming DuckDB (`aci_signals`), `TriageDecisionPass` supporting `--profile default` and `--profile bod-26-04` (CISA BOD 26-04 SSVC `Act` / `Attend` / `Track*` / `Track` actions, SLA buckets `3-day + Forensic Triage` / `14-day` / `60-day` / `Fix on Upgrade`, SAST P1-cap guardrail, and `DecisionsRegistry` reconciliation), unified DuckDB `TopNV2Pass` & `SummaryV2Pass`, and `run_v2_duckdb_pipeline()`.
- **Scan-Over-Scan `DiffEngine` (`core/diff_engine.py`)**: DuckDB `FULL OUTER JOIN` diff engine detecting newly introduced high-risk findings, threat-intel escalations (KEV, EPSS `0.04`/`0.10`, EPSS percentile `90th`/`95th`, CVSS `+1.0` / `Missing` → scored, `internet_facing` flip), verified remediations, shadow-asset deltas, and stale-assumption deferral invalidations (`evaluate_fail_gate`, exit `2` on breach).

#### Dossiers, Roadmaps, Subcommand CLI, Offline Demo, Textual TUI, CI & Benchmarks
- **Decision Defense Dossiers & Client Roadmaps (`src/vulnparse_pin/reporting/`)**: Jinja2 templates (`autoescape`, `md_escape`, zero external CDNs, custom `--template-dir`) producing HTML & Markdown Decision Defense Dossiers (Why Prioritized, Why Deprioritized/Deferred, Invalidated Deferrals, Shadow Asset Disclosure, RunManifest digest), Executive Client Roadmaps, and Diff PR comments.
- **Streaming Exporters & Chunked `RunManifest` (`utils/csv_exporter.py`, `utils/reportgen.py`, `utils/runmanifest.py`)**: Added `export_duckdb_csv` (with `_sanitize_csv_cell`), `export_duckdb_json` (streaming asset-by-asset), `build_runmanifest_from_db`, and 1 MB chunked `_file_sha256`.
- **Subcommand CLI, Offline Demo & Textual TUI (`cli/args.py`, `main.py`, `ui/app.py`, `resources/demo/`)**: Added `scan`, `demo` (<2s 100% offline multi-scanner pack), `diff`, `ui` (optional `vulnparse-pin[ui]` Textual TUI with filters `1–4`/`t`/`k`/`u`/`/`, live `score_trace`, `d` diff tab, `e`/`E` dossier export, `f` deferral modal), `export`, `verify`, `defer`, and `intel` subcommands plus legacy flag compatibility shim.
- **CI Templates, Scale Benchmark & Demo Capture**: Added copy-pasteable Trivy + `vpp` workflows in `examples/ci/` (`github-actions-trivy-vpp.yml`, `gitlab-ci-trivy-vpp.yml`), reproducible 500k–700k scale benchmark harness `benchmarks/bench_scale.py`, and Charm VHS script `documentation/demo/vpp-demo.tape`.
- **Portable Multi-Arch OCI Container (`ghcr.io/qt-ashley/vulnparse-pin`)**: Added multi-stage non-root `Dockerfile` (`uid=10001`, `--read-only` rootfs compatible, `[ui]` Textual support) and multi-arch (`linux/amd64`, `linux/arm64`) GHCR publishing in `.github/workflows/release.yml` with pre-push read-only container smoke checks, SBOMs, and build provenance attestations.
- **Operational Regression Harness (`tests/operational/`)**: Added end-to-end operational test suites covering proprietary vendor-export torture cases, real-world workflows and deployment artifacts, TUI/CLI ergonomics, and documentation/examples truthfulness.

### Changed

- `ConfigProjector` (`core/config_projector.py`) now projects validated `v1`/`v2` YAML/JSON configs into typed `RuntimeConfigBundle` dataclasses (`VppConfigV2`, `ScoringPolicyV2`, `TriagePolicyV2`, `ACIPolicyV2`, `SignalReliabilityPolicy`).
- `NmapAdapterPass` (`core/passes/Nmap/nmap_adapter_pass.py`) streams XML via `lxml.etree.iterparse`, reconciles open ports/exposure onto `.vpp.db` `assets`, and surfaces Nmap-only hosts as `unmatched_shadow`.
- Removed interactive blocking `input()` prompts from `feed_cache.py` (replaced with fail-closed `FeedChecksumError`) and `io_resolution.py` (`--no-csv-sanitize` now requires `--confirm-unsafe-csv`); replaced library `sys.exit(1)` calls with typed `VppError`.
- Explicitly respected user-specified `--db` and `--output-*` paths via `pfh.allow_workspace_root(...)` instead of stripping parent directories into `versions/<ver>/outputs/`.

### Fixed

- Fixed critical non-monotonic EPSS weight inversion in `ScoringPass` (`0.40–0.69` previously weighted `0.4x` below `<0.40` `1.0x`) using monotonic piecewise breakpoints.
- Fixed `enricher.py` KEV/Exploit double-counting (stopped setting `exploit_available = True` solely from `cisa_kev`) and made text exploit heuristics negation-aware (`not exploitable`, `no known exploit`, etc. no longer pollute `verified_exploit` or `enrichment_sources`).
- Fixed `EnrichmentHandoffBuilder.build()` silently dropping `nmap_ctx_config`, `webhook_config`, and `global_config` from `Services`.
- Fixed `nvdcacher.py` `ctx.pfh.open_for_write(..., log=False)` `TypeError`, chunked `WHERE cve_id IN (...)` queries at `<= 900` params, filtered non-CVE sentinels before hydration, fixed `get()` missing-CVE `last_modified` key casing, and replaced hardcoded `end_year: 2025` with dynamic UTC year.
- Fixed `enrichment_source_loader.py` `plan.kev_source == "offline"` check, `aci_pass.py` dead `cap_lateral_movement` guardrail & duplicate `asset_uplift_weight` multiplication, `nessusXML_parser.py` 250-char text truncation & v2 CVSS `#` `IndexError`, `openvasXML_parser.py` `"SENINTEL"` typo, `reportgen.py` `namespace`/`namespaced` mismatch & full-RAM `json.dumps`, and `apppaths.py` `sys.frozen` check.
- Hardened empty-run scan/UI handling, TUI banner scroll clipping, webhook SSRF guardrails, feed/intel cache validation, and real-world vendor parser edge cases across Nessus, OpenVAS, Qualys, Nmap, SARIF, and Nuclei.

## [1.2.2] - 2026-04-27

### Fixed

- TopN config fallback path now correctly logs via `ctx.logger.print_warning` under non-strict semantic failures instead of raising `AttributeError` on `ctx.print_warning`.
- TopN inference `allow_predicates` normalization is now additive over supported defaults to prevent bundled rule invalidation during partial predicate overrides.
- EPSS online stream ingestion now fails closed on HTTPS downgrade redirects and enforces response-size guardrails from `Content-Length` before decompression.
- NVD SQLite security policy now reads runtime validated global config from `services.global_config`, with compatibility fallback for legacy `ctx.config` callers.
- Webhook delivery now honors `webhook.max_retries` and retries transient failures before marking endpoint delivery failed/spooled.
- CSV export on Windows no longer emits doubled CRLF row separators; CSV writer now opens text output with `newline=""`.

### Added

- Regression tests for TopN non-strict fallback behavior, EPSS redirect/size hardening, NVD runtime SQLite policy wiring, webhook retry semantics, and Windows CSV newline behavior.

## [1.2.1] - Hotfix Release for NVD Enrichment Skip Issue

### Fixed

- NVD enrichment no longer skips when using default config: bootstrap initialization now correctly reads NVD year policy from canonical path (`feed_cache.feeds.nvd`) with fallback to legacy path (`feed_cache.nvd`), matching the path hierarchy used by enrichment layers and preventing silent skips on demo/standard runs.
- Updated packaged `config.yaml` nvd start year path to match the canonical path (`feed_cache.feeds.nvd.start_year`) to prevent confusion and ensure consistency across config and code.

## [1.2.0] - 2026-04-24 ACI, Whole-of-CVEs, and Release Hardening

### Added

#### Attack Capability Inference (ACI)

- Attack Capability Inference pass integration in default pipeline (`ACI@1.0`) between `Scoring@2.0` and `TopN@1.0`, including typed output contracts for finding semantics, asset semantics, and ACI metrics.
- ACI configuration model in TopN policy semantics and schema (`topN.schema.json` / `tn_triage.json`), including capability rules, chain rules, token governance (`token_mode`, `signal_aliases`, `disabled_core_tokens`), bounded uplift controls, and exploit-boost tuning.
- ACI-focused test coverage for pass behavior and tie-break integration (`tests/test_aci_pass.py`) plus regression updates across pass-contract/parser smoke/CSV/TopN-alignment tests to ensure `Scoring -> ACI -> TopN` pipeline parity.
- ACI documentation set:
  - `documentation/docs/ACI Feature Explanation.md`
  - `documentation/docs/ACI Rule Authoring Tutorial.md`
  - `documentation/docs/ACI Technical Deep Dive.md`
- Analyst tabletop prioritization guidance in documentation: explicit Operational Action Lane (`OAL`) categories, default precedence rule, and escalation exception criteria for exploitability-vs-chain decisions.
- Repeatable ACI phrase-quality benchmark harness (`tests/test_aci_phrase_benchmark.py`) with curated positive/negative phrase cases (`tests/benchmarks/aci_phrase_benchmark.json`) to track inference drift over time.

#### Whole-of-CVEs Scoring

- Whole-of-CVEs scoring in `ScoringPass` (`Scoring@2.0`): findings with `cve_analysis` now score across all retained CVE records using bounded decay aggregation rather than selecting one authoritative CVE for score calculation.
- Per-finding `score_trace` persistence on normalized finding objects and in scoring derived output, including contributor CVE IDs, per-CVE raw contribution, decay weight, CVSS/EPSS/KEV/exploit metadata, and final scoring rationale.
- Scoring policy knobs for finding-level CVE aggregation in `scoring.json`: `aggregation.finding_cve_score`, `aggregation.finding_cve_decay`, and `aggregation.finding_cve_max_contributors`.

#### GHSA Enrichment

- GHSA CLI-first activation contract: `--ghsa` is now the explicit opt-in path, with bare flag meaning online mode and `--ghsa <path>` meaning offline local advisory source.
- GHSA online lookup budget override via CLI (`--ghsa-budget`) with config default support through `enrichment.ghsa_online_prefetch_budget`.
- GHSA GitHub token env configuration (`enrichment.ghsa_token_env`) now defaults to `VP_GHSA_TK` with fallback to `GITHUB_TOKEN` for authenticated advisory API sessions.
- GHSA enrichment metadata on findings (`enrichment_sources`, `confidence`, `confidence_evidence`) with schema coverage updates.
- Global packaged enrichment config support for GHSA source selection and confidence policy tuning (`resources/config.yaml` + config schema).
- Enrichment seam flow completion across source loading, application, and post-enrichment handoff/indexing boundaries.
- GHSA offline file I/O governed by `ctx.pfh` (`ensure_readable_file`, `ensure_readable_dir`, `open_for_read`) matching the existing PFH contract; regression test added to `test_ghsa_enrichment.py`.
- GHSA SQLite warm-cache (`ghsa_cache.sqlite3`) keyed on `(cve_id, advisory_id)`: target CVE hydration on warm runs skips full advisory-directory rescan entirely.
- GHSA SQLite signature/quarantine hardening: SHA-256 digest with optional HMAC-SHA-256 (`VP_SQLITE_HMAC_KEY` env var), tamper-detected files are quarantined with a timestamp suffix and a clean index is rebuilt automatically — mirrors the NVD `nvd_cache.sqlite3` pattern.
- GHSA SQLite permission hardening: POSIX `0o600` enforcement and world-writable rejection; Windows PFH readability check.
- `_is_valid_cve_id()` validator on `GHSAEnrichmentSource` — CVE IDs are validated before use in SQL queries to prevent unexpected query behaviour from malformed input.
- Parallel advisory JSON reads during cold GHSA directory parse (`ThreadPoolExecutor`, up to 8 workers) — I/O-bound phase is now multi-threaded.
- GHSA SQLite upsert batch size increased 1 000 → 2 000; signature file is rewritten after every batch commit.
- GHSA cache retention policy controls under `enrichment.ghsa_cache` with schema-validated keys: `sqlite_max_age_hours` and `sqlite_max_rows`.
- GHSA online CVE advisory lookup added using GitHub advisories query endpoint (`/advisories?cve_id=...`) with per-CVE response caching.
- GHSA SQLite prune telemetry counters added (`runs`, `age_deleted`, `cap_deleted`, `last_row_count`) with debug logging for retention observability.
- GHSA pipeline online source mode enabled via `enrichment.ghsa_source: online`; loader now prefetches a bounded CVE set for run-time enrichment without local advisory files.
- GHSA package-based fallback matching wired: findings now derive package tokens from title/description/plugin text and match against GHSA advisory package index when CVE-based GHSA misses.
- GHSA confidence policy now supports advisory-derived signal tuning through `confidence.ghsa_signals`, including bounded advisory bonuses and optional high-severity exploitability promotion.

#### Qualys and Ingestion Quality Controls

- Qualys parser integration (`qualys_parser.py`) with detector wiring and regression coverage in `test_qualys_parser.py`.
- Qualys XML parser guardrails and schema-variant support upgrades: root/tag aliases (`SCAN`/`SCAN_REPORT`, `ASSET`/`HOST`, `VULN`/`VULNERABILITY`), defensive size/value bounds, and broader CVSS/CVE field extraction compatibility.
- New Qualys CSV parser (`qualys_csv_parser.py`) with detector registration, schema-variant header aliases, delimiter sniffing, malformed-row skipping, and ingestion metadata propagation.
- Ingestion quality controls on normalization path: `--allow-degraded-input` (bool optional), `--strict-ingestion`, `--min-ingestion-confidence`, and `--show-ingestion-summary`.
- Ingestion metadata fields on findings are now first-class output contract elements (`source_format`, `fidelity_tier`, `missing_fields`, `degraded_input`, `ingestion_confidence`, `confidence_reasons`) with schema and CSV coverage.
- RunManifest decision-ledger ingestion events for parser row quality and ingestion gate outcomes (dropped rows, malformed rows skipped, strict-mode rejection, min-confidence threshold rejection).

#### Nmap Context Integration

- Nmap parser scaffold (`nmap_parser.py`) added as an experimental foundation path for future enrichment/context signals.
- `NmapAdapterPass` (`nmap_adapter@1.0`) wired as a derived-context pass: parses Nmap XML output, maps open ports and NSE CVEs to scan asset IDs, and writes a `DerivedPassResult` that downstream passes consume without mutating findings.
- `--nmap-ctx` / `-nmap` CLI flag: accepts a path to a Nmap XML file (`.xml` extension enforced); opt-in only, `None` by default.
- TopN ranking tiebreak on Nmap-confirmed open ports: equal-score findings and assets that have a confirmed open port rank higher than those without, producing deterministic ordering without changing numeric scores.
- `nmap_ctx` config section in `config.yaml` and `config.schema.json` with two policy knobs:
  - `port_tiebreak_enabled` (bool, default `true`): gates the TopN ranking tiebreak.
  - `scoring_port_bonus` (float, 0.0–5.0, default `0.0`): optional raw-score addend applied when an Nmap open port is confirmed on a finding's service port.
- `ScoringPolicyV1.nmap_port_bonus` field: sourced from `nmap_ctx.scoring_port_bonus`; propagated through both inline and process-pool scoring paths.
- `Services.nmap_ctx_config`: passes the runtime `nmap_ctx` config dict to all passes without re-reading config files.
- Decision ledger events for all four `NmapAdapterPass` execution paths (`NMAP_CTX_DISABLED`, `NMAP_CTX_ENABLED`, `NMAP_CTX_FAILED`, `NMAP_CTX_INVALID_FORMAT`) with structured evidence fields (host count, matched asset count, join rate, source file, error text).
- `DecisionReasonCodes` extended with four new nmap_ctx reason codes.

#### Reporting and Export

- CSV output presentation profiles via `--csv-profile` (`full`, `analyst`, `audit`) with default backward-compatible schema preserved under `full`.
- Markdown report enrichment to surface aggregated whole-of-CVEs context in top-risk sections (Finding Agg CVEs, Agg Exploitable, Agg KEV).
- Executive and technical markdown quality sections: Decision Context, Data Quality Scorecard, Remediation Plan by Time Horizon, Risk Concentration, Tie-Break Explainability, Analyst Caveats, and Trust and Provenance framing.
- Markdown terminology clarification: top-risk tables now use `Finding Agg CVEs` to explicitly denote finding-level score-contributor breadth.
- RunManifest pass-summary metric alignment for whole-of-CVEs semantics: Scoring, TopN, and Summary now surface aggregated-context counters needed for audit and operator traceability.
- Output interpretation documentation for analyst workflows, including JSON/CSV/Markdown/RunManifest reading order and practical triage guidance.

#### Webhooks and External Integrations

- HMAC-SHA256 signed webhook delivery (`utils/webhook_delivery.py`): scan-complete events are POSTed to one or more configured HTTPS endpoints with `X-VPP-Signature`, `X-VPP-Timestamp`, `X-VPP-Nonce`, `X-VPP-Key-Id`, and `X-VPP-Event` headers; redirects are blocked.
- Webhook config block in `config.schema.json` and `resources/config.yaml`: 13 validated fields including `signing_key_env`, `key_id`, connect/read/total timeouts, `max_retries`, `max_payload_bytes`, `replay_window_seconds`, `allow_spool`, `spool_subdir`, and a typed `endpoints` array (max 32) each with `url`, `oal_filter`, and `format`.
- `WebhookEndpointConfig` and `WebhookRuntimeConfig` frozen dataclasses added to the domain model; `Services` carries a `webhook_config` field populated at bootstrap.
- Semantic validation for webhook config in `ConfigValidator._validate_webhook_config()`: enforces HTTPS-only URLs, no embedded credentials, total timeout ≥ max(connect, read), and at least one enabled endpoint when `enabled: true`.
- `--webhook-endpoint URL` CLI flag for one-off HTTPS delivery without a config file change; `--webhook-oal-filter LANE` restricts payload to a single Operational Action Lane (`all`, `P1`, `P1b`, `P2`).
- OAL lane filtering in webhook payload construction: `top_findings` are filtered to the configured lane before serialisation; `oal_filter_applied` field in the payload body records which lane was active.
- Spool fallback (`webhook_spool/webhook_<ts>_<nonce>.json`) written when HTTP POST fails or raises an exception, so no event is silently dropped.
- Six new `DecisionReasonCodes` constants (`WEBHOOK_EMIT_STARTED`, `WEBHOOK_EMIT_SUCCEEDED`, `WEBHOOK_EMIT_FAILED`, `WEBHOOK_EMIT_SKIPPED_DISABLED`, `WEBHOOK_EMIT_SKIPPED_POLICY`, `WEBHOOK_EMIT_SPOOLED_FOR_RETRY`) recorded via `LedgerService.append_event()` for full RunManifest traceability.
- Webhook emission called in `run_output_and_summary()` before RunManifest snapshot, guaranteeing all delivery events appear in the final audit trail.

### Changed

- Dependency baseline refresh for release packaging:
  - `requests >= 2.33.1`
  - `platformdirs >= 4.9.6`
  - `pytest (dev) >= 9.0.3`
  - `cyclonedx-bom (sbom) >= 7.3.0`
- Packaging metadata now explicitly advertises Python 3.13 and 3.14 classifier support.
- README Python support badge corrected to match package minimum (`3.11+`).

- TopN now explicitly requires `ACI@1.0`; when ACI output is missing, TopN emits a soft no-op artifact with dependency-aware status/error metadata and decision-ledger evidence.
- TopN ranking keys now incorporate bounded ACI uplift as deterministic tie-break signal at finding/global/asset ordering layers while preserving score semantics.
- Markdown report generation now receives runtime CLI args so enrichment-source status is rendered from actual run flags instead of static assumptions.
- Executive/technical markdown reports now include ACI metric snapshots, capability and chain distributions, confidence buckets, and top-asset finding-to-capability mapping with analyst caveats.
- Triage methodology language standardized across docs to reflect a real-world impact probability first default model, with explicit guidance to tune config/policy to environment, risk appetite, compliance obligations, and business goals.
- TopN config model now includes `triage_policy` controls for operational lane policy (`P1`/`P1b`/`P2`) with schema + semantic validation and packaged defaults in `tn_triage.json`.
- Markdown ACI mapping tables now render policy-lane classification per finding (config-backed), so analyst handoff includes explicit lane context alongside confidence and chain signals.
- Markdown ACI asset mapping now includes TopN-derived asset context tags (for example externally-facing inference, public-service-port inference, exposure confidence, criticality, and concentration hints).
- Default JSON output now suppresses presentation-only score overlay fields unless `--presentation` is enabled, while preserving derived scoring pass artifacts for auditability.

- Security hardening stream completed for feed/download surfaces: decompression size caps, HTTPS-only feed override handling, and response-size guardrails for external threat-intel fetch paths.
- PFH hardening and reliability updates landed, including chmod error-path handling and tighter policy enforcement behavior under protected write/read flows.
- GHSA activation is now strict CLI-only at runtime: config no longer auto-enables GHSA when `--ghsa` is absent.
- GHSA loader now supports advisory-database repository layout directly (`advisories/github-reviewed/...`) for local offline enrichment operations.
- GHSA source loader in `enrichment_source_loader.py` now passes scan target CVEs and `force_reindex` flag into `load_offline()` for focused SQLite hydration.
- All GHSA SQLite operations (`_sqlite_has_rows`, `_sqlite_hydrate_targets`, `_sqlite_upsert_rows`, `_sqlite_clear`) now verify signature before acting and quarantine on failure.
- `_extract_cves` normalisation tightened: `strip()` applied before `upper()` to handle whitespace-padded alias strings.
- GHSA SQLite now prunes stale and excess rows using config-driven retention policy during init and post-upsert cycles.
- GHSA `enrich_finding(..., online=True)` now performs real CVE-based GHSA API lookup when offline maps miss, then indexes returned advisories for subsequent cache hits.
- Enrichment core now accepts and processes `ghsa_package_data` alongside `ghsa_data` so package-derived GHSA matches contribute references and confidence metadata.
- GHSA online requests now build authenticated GitHub advisory headers when a token env var is present, without logging secret values.
- `load_score_policy` in `runtime_helpers.py` now accepts `nmap_port_bonus` kwarg and threads it through to `ScoringPolicyV1`.
- `policy_values` dict in `_score_parallel` extended with `nmap_port_bonus` key so the process-pool scoring path stays in sync with the inline path.
- Packaged scoring config advanced to `version: v2` to reflect whole-of-CVEs scoring semantics.
- `ScoringPass` now writes `raw_risk_score`, `risk_score`, `risk_band`, and `score_trace` back onto mutable finding objects so vulnerability-level JSON output carries the same audit trace as the derived scoring artifact.
- TopN ranking tie-breakers now account for whole-of-CVEs breadth signals from scoring traces (exploitable contributor count, KEV contributor count, and total contributor count) before falling back to stable IDs.
- Summary metrics now consume `Scoring@2.0` trace union flags and contributor metadata so overview counts, top-risk entries, and remediation priority buckets reflect aggregated CVE context rather than only finding-level booleans.
- Output orchestration now threads `--csv-profile` through CSV export generation.
- TopN process-pool worker ranking logic now mirrors sequential tie-break behavior for whole-of-CVEs contributor breadth signals, preserving deterministic ordering parity across execution paths.
- TopN `finding_text` inference hardening: source-weighted token scoring (title/description/plugin_output with configurable weights), diminishing-return scaling on repeated token hits, bounded weighted cap, conflict-token penalty layer, and deterministic per-finding evidence traces; all knobs are configurable via `tn_triage` inference policy.
- Regression coverage expanded for output-presentation workflows (`--csv-profile`, markdown report rendering, and CLI output flag matrix behavior).

### Performance

- GHSA cold vs warm loader benchmark on local advisory database (target set: 5,000 CVEs) showed `33.865s` cold vs `0.182s` warm (`~186x` speedup) using SQLite hydration path.
- End-to-end online GHSA pass on 5k Nessus sample completed successfully with online prefetch (`25` CVEs queried) and `22` GHSA-attributed findings in output.
- Release-readiness validation run set executed successfully:
  - Focused regression suite: `39 passed`
  - 5k E2E full enrichment: completed successfully (`release_validation_full` artifacts)
  - 5k E2E reduced enrichment: completed successfully (`release_validation_reduced` artifacts)

### Fixed

- Executive markdown risk distribution rendering issue where template/code-like output could appear instead of resolved numeric values.
- Enrichment source status display in markdown reports now accurately reflects runtime enable/disable state for KEV, EPSS, Exploit-DB, NVD, and GHSA.
- ACI over-inference noise reduced with guardrails:
  - `remote_service`-only signals no longer imply `remote_execution` or `initial_access`.
  - protocol-only (`smb`/`ssh`/`rdp`/`rpc`) signals no longer imply `lateral_movement` by themselves.
  - generic `exposure` token removed from core-token mapping to reduce false information-disclosure inference.
- Zero-inference reporting clarity improved: reports now include explicit diagnostics and a mapping note when ranked findings exist but all entries are `None inferred` under current ACI thresholds.

- GHSA SQLite signature write path now matches PFH open/write API contract, preventing cache-init disablement under strict handler validation.
- GHSA test context fixture now roots cache paths under pytest temp roots, preventing false PFH root-policy failures during test runs.
- Defensive CSV parsing bug fix in Nessus CSV path: row iteration now stays inside file-handle context to avoid closed-file runtime errors under malformed input handling.

### Notes

- Release hardening completed without adding a newly bundled Nessus sample or a bundled Qualys sample artifact. Validation is based on targeted synthetic/adversarial fixtures, focused parser regression suites, and public-format references.

### Deferred

- NVD + GHSA SQLite consolidation into a single database (separate tables). Deferred to allow independent lifecycle tuning and minimise blast radius.

## [1.1.1] - 2026-04-05 Governance and Architecture Hardening

### Added

- Strict schema validation for all runtime config files (`config.yaml`, `scoring.json`, `tn_triage.json`) during config load.
- New configuration schemas: `core/schemas/config.schema.json`, `core/schemas/scoring.schema.json`.
- TopN soft no-op dependency artifact when `Scoring@1.0` is unavailable, including explicit error metadata.
- Pass dependency declarations and pipeline dependency/order validation in `PassRunner`.
- RunManifest TopN pass summary metrics now include skip status and error code when applicable.
- Governance guardrail docs: ADR workflow, architecture review checklist, and deprecation/versioning policy.
- Enrichment seam contract: implementation-ready boundary design with staged migration and rollback guidance (`Enrichment Seam Contract.md`).
- Config seam contract: implementation-ready boundary design with staged migration and rollback guidance (`Config Seam Contract.md`).
- Config seam architecture (4-stage refactor) with dedicated `ConfigSource`, `ConfigValidator`, `ConfigProjector` modules and ADR-0001 decision record.
- `--output_all BASENAME` now derives all output artifact paths from a single base name stem: `<base>.json`, `<base>.csv`, `<base>_summary.md`, `<base>_technical.md`, `<base>_runmanifest.json`. Individual output flags still override specific artifacts when provided alongside `--output_all`.

### Changed

- Parser lifecycle metadata now supports `stability` and deprecation markers in parser specs.
- Nessus/OpenVAS JSON parser specs are now explicitly marked as `experimental` and `deprecated`.
- Parser spec `formats` fields were normalized to tuple form for single-format entries.
- Enrichment source summary now reports `exploitdb` enablement truthfully instead of hardcoded true.
- Default global config now includes explicit `version: v1` marker.

### Fixed

- TopN pass contract behavior now remains pass-compatible on missing dependencies by returning a derived artifact rather than a scan object.
- Pass pipelines with missing or misordered declared dependencies now fail fast with explicit validation errors.
- `--output_all` CLI flag redefined as a `BASENAME` string argument; was incorrectly declared as a boolean store-true flag causing argparse to raise "expected one argument" when used.
- Removed spurious f-string with no interpolated variables in `markdown_report.py`.

## [1.1.0] - 2026-03-29 Auditability and Provenance Update

This release introduces comprehensive auditability and provenance tracking for VulnParse-Pin runs. The new Execution Framework captures detailed lifecycle events for each pass and enrichment phase, records input and configuration hashes, and produces a verifiable RunManifest artifact that allows offline integrity and schema validation of the run outputs.  

This ensures that every run can be independently verified for correctness, traceability, and tamper-evidence, providing security teams with confidence in the integrity of the prioritized vulnerability outputs.  

Incident Response, forensics, and compliance teams can now rely on the RunManifest to demonstrate exactly what occurred during a given run, what inputs were used, and how decisions were derived, without needing to rerun the processing pipeline.

### Added

- **RunManifest execution artifact** with embedded decision ledger output via `--output-runmanifest`.
  - Includes runtime metadata, input/config hashes, output references, enrichment summary, pass summaries, and verification block.
- **Decision ledger runtime service** (`LedgerService`) with append-only hash chaining.
  - Pass lifecycle events (`pass_start`, `pass_end`, `pass_error`) now captured during orchestration.
  - Enrichment lifecycle events (`phase_start`, `phase_end`) now captured in the pipeline.
- **RunManifest schema contract** (`core/schemas/runManifest.schema.json`) and runtime schema validation support.
- **RunManifest integrity verification** with chain continuity, entry hash recomputation, and manifest digest verification.
- **Standalone RunManifest verifier command**: `--verify-runmanifest <PATH>` for offline schema/integrity validation without rerunning scan processing.
- **RunManifest mode controls**: `--runmanifest-mode compact|expanded`.
  - `compact` remains default for bounded artifact size.
  - `expanded` emits richer decision detail in Scoring/TopN event emission paths.
- **Decision reason code registry** (`DecisionReasonCodes`) with stable reason identifiers for explainability.
- **Pass-phase metrics in runmanifest** now populated from real pass outputs (Scoring, TopN, Summary) rather than placeholders.
- **New documentation**:
  - `documentation/docs/RunManifest.md`
  - `documentation/docs/RunManifest_Technical.md`
  - Usage updates for generation, mode selection, and verification workflows.
- **RunManifest test suite** covering schema, integrity, tamper detection, reason-code presence, pass metrics, and file verification flows.

### Changed

- Demo output defaults now include `demo_runmanifest.json` when runmanifest output is requested in demo workflow.
- Output orchestration now writes RunManifest alongside JSON/CSV/Markdown artifacts when configured.
- Runtime services container extended with `ledger` and `runmanifest_mode` fields to support explainability and artifact controls.

### Fixed

- Fixed empty `pass_summaries[*].metrics` in RunManifest by deriving metrics from actual pass outputs.
- Reduced analyzer noise in verification flow by narrowing exception handling for verifier path.

## [1.0.3] - 2026-03-28

### Added

- **Derived Asset Criticality Architecture**: Moved asset criticality derivation from parser normalization to the `ScoringPass`, ensuring true derived characteristics are owned by appropriate pass phases.
  - `ScoringPass` now computes `asset_criticality` from risk-band thresholds (`Extreme`, `High`, `Medium`, `Low`).
  - Criticality threshold configuration added to `scoring.json` with sensible defaults.
  - Asset criticality persisted back to `ScanResult.assets[*].criticality` for downstream pass consumption.
  - Removed parser-layer criticality assignment from `NessusParser` and `OpenVASParser` (data normalization scope reduced per architecture principle).
- **TopN Pass Criticality Integration**: Updated asset ranking logic to prioritize current-scan derived criticality over stale index observations.
  - TopN asset ranking now merges current `ScanResult.assets[*].criticality` into parallel pipeline inference state.
  - Asset observations now inherit derived criticality for consistent exposure-management decisions.
- **Enhanced Markdown Reports**:
  - Executive report now includes "Recommended Asset Target List" table showing vulnerable assets with derived criticality, critical/high risk counts, and top CVE per asset.
  - Executive report now includes SLA recommendation note based on criticality distribution.
  - Technical report asset analysis table now displays criticality column for visibility.
  - Both reports now clearly leverage scored risk-band criticality (not scanner severity).
- **Presentation Overlay Criticality Storage**: Asset-level derived criticality and scored risk-band counts now materialized in presentation overlay for both `flatten` and `namespace` modes.
  - Overlay asset entries include: `criticality` (string), derived scoring context (risk-band thresholds and counts).
- **Exploit References Schema Compliance**: Fixed `exploit_references` field emission to conform to schema contract.
  - Changed from non-compliant `exploit_references: {}` object to schema-compliant `exploit_references: [{ "cve": "CVE-xxx" }, ...]` array of dicts.
  - Updated CSV exporter to support both new list-of-dicts format and legacy dict format for backward compatibility.
  - Added regression test (`test_exploit_references_shape.py`) to prevent backsliding.
- **Comprehensive JSON Schema for ScanResult**: Packaged as `core/schemas/scanResult.schema.json` with field-level descriptions, type constraints, and enum validation.
  - Added schema documentation artifact (`ScanResult_Schema.md`) with complete field reference, examples, validation instructions, and common Python patterns.
  - Schema validation included in `pyproject.toml` package resources for runtime contract enforcement.
- **Immutable post-enrichment indexing** (`PostEnrichmentIndex`) with O(1) pass-phase finding lookups.
- **Criticality predicate** (`criticality_is`) added to TopN inference engine for `extreme|high|medium|low` asset classification.
- **Bundled criticality-aware inference rule** (`critical_asset_hint`) in `tn_triage.json` applying +1 exposure weight for `extreme` and `high` criticality assets.
- **New CLI enrichment controls** with online-by-default semantics and explicit disable/source selection:
  - `--no-kev`, `--no-epss`, `--no-exploit`
  - `--kev-source`, `--epss-source`, `--exploit-source`
  - `--kev-feed`, `--epss-feed`
- **Graduated confidence scoring** in `NessusXMLParser.detect_file` and `OpenVASXMLParser.detect_file` returning `(float, list[tuple[str, str]])` instead of a plain `bool`.

### Fixed

- Fixed `asset.criticality` schema definition and documentation to match derived scoring logic (values: `Extreme|High|Medium|Low`).
- Fixed enrichment conditional precedence so KEV/EPSS enrichment execution is evaluated correctly.
- Fixed CSV exporter sentinel handling for `cvss_score`, `epss_score`, and `asset_avg_risk_score` — all now emit `-1.0` when no score data is available.
- Fixed `_sniff_format` to strip leading UTF-8 BOM before format detection so BOM-prefixed XML/JSON inputs are classified correctly.
- Fixed exploit references schema contract violation (now array of dicts, not bare object).

### Changed

- Removed legacy enrichment flags `--enrich-kev`, `--enrich-epss`, and `--enrich-exploit` (hard rename).
- Updated CLI matrix coverage and user documentation for the new enrichment flag model.
- Refactored asset criticality ownership: parser normalization no longer assigns criticality; derived passes own it.
- Updated markdown report generation to use derived scored risk-band criticality (not scanner severity) for asset prioritization and presentation.
- Validated the full OpenVAS XML pipeline against `tests_output/diverse_openvas_mixed.xml`; detection selected `openvas-xml` at `0.95` confidence and successfully generated JSON, CSV, executive Markdown, and technical Markdown artifacts.
- Schema validation on demo output confirmed zero schema errors (including exploit references shape fix).

## [1.0.2] - 2026-03-25

### Added

- Added `--demo` CLI flag for a one-command end-to-end run using a bundled Nessus sample.
- Added automatic demo behavior that forces online enrichment mode and enables all four output artifacts (JSON, CSV, executive Markdown, technical Markdown).
- Added packaged Nessus demo resource support (`resources/*.nessus`) so the demo sample resolves reliably in installed environments.
- Added generated 5k synthetic Nessus benchmark dataset support and tooling (`tests/generate_5k_nessus.py`) with reproducible 10-asset, 5,000-finding coverage.
- Added new value and scoring documentation artifacts: `docs/Value_Proof_Analysis.md`, `docs/CVSS_vs_VulnParse_Scoring_Comparison.md`, and `docs/Value_Proposition_One_Pager.md`.
- Added `--demo` usage instructions to `README.md` and `docs/Usage.md`.

### Fixed

- Fixed CLI summary banner output location rendering to display clean output filenames.

### Changed

- Updated Markdown report templates to clearly separate scanner severity from VulnParse-Pin derived risk bands.
- Updated executive and technical report risk tables with explicit "Primary Drivers" context (KEV, public exploit, EPSS threshold signals).
- Updated benchmark and performance documentation with the 5k demo-derived dataset and measured throughput/runtime snapshot.
- Updated `README.md`, `ROADMAP.md`, and overview docs to reflect demo workflow, prioritization messaging, and current documentation structure.

## [1.0.1] - 2026-03-22

### Added

- Added `ROADMAP.md` with planned milestones for v1.1.0, v1.2.0, and v1.3.0-1.5.0+.

### Fixed

- Fixed a minor documentation typo in `docs/Getting Started In 5 Minutes.md`.

### Changed

- Updated `CHANGELOG.md` with the new roadmap section and minor formatting adjustments.

## [1.0.0] - 2026-03-18

### Added

- CSV export sentinel value (`-1.0`) for findings with no numeric enrichment score, preventing `TypeError` on `round(None)`.
- Five TopN pass contract tests covering asset exhaustiveness, finding completeness, no cross-asset leakage, deterministic index sorting, and score-rank consistency.
- CLI aliases for `--forbid-symlinks_read` and `--forbid-symlinks_write` (underscore variants) alongside the canonical hyphenated forms.
- Stability tier documentation in `docs/Detection and Parsing.md` (XML paths stable, JSON paths experimental).
- Expanded deferred-scope list in `docs/Known Limitations.md` (Shodan enrichment, CVSS v2, extended enrichment, strict schema validation, JSON parser parity).

### Fixed

- CSV exporter no longer raises `TypeError` when exporting findings that have no CVE and therefore no numeric enrichment scores.
- Editable install no longer shadowed by stale `rc1` physical package copy in site-packages.

### Changed

- Removed two `TODO: VERIFY` uncertainty markers from `topn_pass.py` after contract tests confirmed correct behavior.
- `pyproject.toml` classifier updated from `Development Status :: 4 - Beta` to `Development Status :: 5 - Production/Stable`.

## [1.0.0-rc4] - 2026-03-15

### RC4 Added

- GitHub Pages documentation deployment workflow.
- GitHub Pages documentation updates and project favicon.

### RC4 Changed

- CLI argument wording and UX polish for clarity.

## [1.0.0-rc3] - 2026-03-13

### RC3 Fixed

- Packaging resource inclusion for release distributions.

## [1.0.0-rc2] - 2026-03-13

### RC2 Changed

- Release workflow and CI configuration fixes for RC publishing.
- Versioning/release metadata updates for the RC pipeline.

## [1.0.0-rc1] - 2026-03-11

### RC1 Added

- JSON Schema validation support for normalized `ScanResult` data.
- Canonical `asset_id` support on `Asset` objects.
- Post-normalization default schema validation.
- Additional unit tests for schema detection, schema validation, and pass contracts.
- Real-sample validation coverage for Nessus and OpenVAS parsing flows.
- Packaging metadata improvements in `pyproject.toml`.
- `CHANGELOG.md` for release tracking.

### RC1 Changed

- Refactored application startup and orchestration into focused modules under `vulnparse_pin.app`.
- Refactored CLI argument handling into `vulnparse_pin.cli.args`.
- Refactored TopN worker logic into a dedicated module without changing public contracts.
- Updated downstream processing to treat `Asset.asset_id` as the canonical source of truth.
- Improved parser-selection tie-breaking in `SchemaDetector` to honor confidence, priority, then parser name.

### RC1 Fixed

- Corrected XML parser exception handling to use the proper XML `ParseError`.
- Removed unintended dependency path caused by incorrect parse exception usage.
- Fixed asset-to-finding ID consistency issues in parser outputs.
- Fixed downstream scoring/reporting usage of asset identity to avoid relying on finding-level IDs.
- Resolved various unused import and unused variable issues in parser modules.

[Unreleased]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.2.0-rc1...HEAD
[2.2.0-rc1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.2...v2.2.0-rc1
[2.1.2]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.1...v2.1.2
[2.1.1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.1.0...v2.1.1
[2.1.0]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/QT-Ashley/VulnParse-Pin/compare/v1.2.2...v2.0.0
[1.2.2]: https://github.com/VulnParse-Pin/VulnParse-Pin/compare/v1.2.1...v1.2.2
[1.2.0]: https://github.com/VulnParse-Pin/VulnParse-Pin/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/VulnParse-Pin/VulnParse-Pin/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/VulnParse-Pin/VulnParse-Pin/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/VulnParse-Pin/VulnParse-Pin/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.2
[1.0.1]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.1
[1.0.0]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.0
[1.0.0-rc4]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.0-rc4
[1.0.0-rc3]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.0-rc3
[1.0.0-rc2]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.0-rc2
[1.0.0-rc1]: https://github.com/VulnParse-Pin/VulnParse-Pin/releases/tag/v1.0.0-rc1
