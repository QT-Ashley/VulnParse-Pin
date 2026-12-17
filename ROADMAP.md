# Roadmap

This document tracks shipped milestones and upcoming work for VulnParse-Pin (`vpp`).

## Current Release: v2.2.0 (Apache-2.0 — Closed-Loop Remediation Handoffs, Automated BOD 26-04 Forensic Triage, Zero-Server GitOps, OCSF Cloud, Native VEX, Extended Intel, CMDB Adapters & Proven Accuracy Campaign)

**Status**: Shipped (Expands `.vpp.db` to **17 tables** with `remediation_handoffs`, `vex_statements`, and `triage_runs`, expands the CLI to **14 subcommands** with `vpp triage`, advances `vpp mcp` to **13 tools** (`8` read-only + `5` write-gated across `6` scopes), ships a 4-layer accuracy campaign + 1,000,000-finding lifecycle scale hardening, Automated CISA BOD 26-04 3-day forensic triage, OCSF cloud ingestion, native VEX governance, VulnCheck KEV++ / ENISA EUVD overlays, enterprise CMDB compilers, and zero-server GitOps overlays)

- [done] **Automated CISA BOD 26-04 "3-Day Tier" Forensic Triage Runner (`vpp triage`, `vpp verify`, `vpp defer`, `vpp diff`, `vpp mcp`, `vpp gui`, `benchmarks/triage_drill/`)** — Ships `7` CISA 6-step `TriagePlaybook@1.0` YAML playbooks (Windows IIS/Exchange, Linux service/container, FortiOS, PAN-OS, Ivanti Connect Secure, plus Windows/Linux baselines), a 3-tier hybrid router backed by the third signed pure-Python ML model (`triage_archetype_v1_core.json`, `0.9643` accuracy, `0.9985` macro ROC-AUC, `11/11` OOD refusal), zero-interpolation PowerShell (`.ps1`) and POSIX `/bin/sh` (`.sh`) read-only collectors (with manual vendor DFIR checklists for edge appliances), a ReDoS-hardened IOC analyzer, cryptographic `TriageEvidenceManifest@1.0` packing/verification (`32 MiB` manifest, `4,096 ingested artifacts / 4,160 sealed bundle files`, `1 GiB` extracted, optional HMAC via `VP_TRIAGE_HMAC_KEY`), DB-backed `forensic_evidence` deferral gating (`triage_runs` table #17), `vpp diff --fail-on triage-unverified`, Overview readiness UI (`GET /api/triage-runs`, `vpp_list_triage_runs`, `vpp_create_triage_plan` gated on `triage` scope), and a 6-scenario offline drill (`6/6` scenarios passing in ~3.2s vs. 30-min SLA ceiling).
- [done] **Closed-Loop `RemediationHandoff@1.0` & Verification (`vpp export`, `vpp diff`, `vpp mcp`, `vpp gui`)** — Cryptographically sealed `RemediationHandoff@1.0` contracts (`handoff-json`, `agent-pr-bundle` containing `handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS`), untrusted scanner-text sanitization (`prompt_sanitization.py`), optional HMAC signing (`--handoff-hmac-env` / `VP_HANDOFF_HMAC_KEY`), pinned-IP HTTPS webhook dispatch (`--webhook-url`), MCP `vpp_create_handoff` & `vpp_create_triage_plan` (`13` total tools: `8` read + `5` write), GUI **Handoff Builder** & **Shadow-IT Quick-Tag**, and post-patch verification via `vpp diff --verify-handoff` (`--base`/`--target`, `--fail-on handoff-unverified` -> `VERIFIED_CLOSED`, `PARTIALLY_CLOSED`, `UNRESOLVED`, `UNVERIFIED_ASSET_MISSING`, `REGRESSED_OR_NEW_EXPOSURE`).
- [done] **Zero-Server GitOps Overlays (`assets.d/` & `decisions.d/`), Fragment Export & OCC** — Lexicographic `*.yaml`/`*.yml` overlay directory loading across `--assets` and `--decisions` with fail-closed duplicate-ID/key conflict detection, symlink/non-regular file rejection, `32 MiB`/file & `64 MiB`/dir caps, single-pass aggregate SHA-256 digests, zero-DB-write PR fragment emission (`vpp defer --output-fragment` / `--fragment-dir`, MCP `vpp_propose_deferral` fragment mode, read-only GUI `gui_render_decision_fragment`), directory `.vpp.lock` serialization, and Optimistic Concurrency Control (`--expected-sha256`, HTTP `ETag`/`If-Match` -> `409 Conflict`).
- [done] **4-Layer Proven Accuracy Campaign & 1M-Finding Scale Hardening (`benchmarks/accuracy/`, `benchmarks/bench_scale.py`)** — Reproducible offline suite verifying strict no-lookahead temporal generalization (`cutoff_year=2025`, `46.03%` alert-volume reduction at 80% recall vs `CVSS >= 7.0`, ECE `0.037–0.040`), labeled 8-scanner ground-truth corpus (`1.0` extraction across Wave 1/Wave 2, `1.0` dedup F1 with `0.0` false merges, `5/5` CVSS tiers, `7/7` BOD 26-04 SLAs, `2/2` negation/SAST guardrails, `VERIFIED_CLOSED` handoff, `3/3` OCSF & `2/2` VEX fixtures), 32 GB Linux lifecycle scaling up to `1,000,000` raw findings (`560,706` unique, WAL `0 -> 0 B` checkpoint, `12,280.70 MiB` Peak RSS), and an isolated 15-service multi-subnet closed-loop container fleet.
- [done] **OCSF Cloud Ingestion (`2002` & `2003`) & Cloud Asset Correlation** — Streaming OCSF Vulnerability Finding (`2002`) and Compliance Finding (`2003`) parser (`ocsf_parser.py`) supporting single JSON objects, arrays, envelopes, JSONL, and bounded `.json.gz`/`.jsonl.gz` (`BoundedDecompressStream`), normalized AWS ARN / GCP resource path / Azure Resource ID correlation with anti-false-merge guards, and `cloud_cspm: 0.85` signal reliability scoring.
- [done] **Native VEX Governance (`OpenVEX v0.2.0` & `CycloneDX 1.5/1.6`)** — `--vex` ingestion on `vpp scan` persisting `vex_statements` and `runs.vex_sha256` into DuckDB and `RunManifest`, fail-closed `justification` + `impact_statement` requirements for `not_affected` suppressions, and hash-chained `VEX_CONFLICT_OVERRIDE` ledger overrides whenever CISA KEV, `BOD 26-04` P1, or `active_dast`/exploit evidence refutes a suppression claim.
- [done] **Extended Threat Intelligence (`VulnCheck KEV++` & `ENISA EUVD`)** — Signed `0o600` SQLite overlays (`--vulncheck-kev`, `--euvd`, and opt-in pinned-IP HTTPS `vpp intel sync`) providing bounded supplemental scoring while keeping `BOD 26-04` strictly CISA-KEV-only.
- [done] **Enterprise CMDB Compilers & Standalone Snapshot Collector (`vpp assets`, `scripts/pull_cmdb_snapshot.py`)** — Offline `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, and `crowdstrike-hosts-json` compilers plus a zero-dependency stdlib HTTPS snapshot collector.
- [done] **MCP & GUI Transport Security Hardening** — Scoped MCP least privilege (`--mcp-scopes` across `read,export,handoff,defer,scan,triage`), `--allowed-host` explicit allowlisting blocking wildcard `0.0.0.0`/`::` host headers, stdio framing caps, `Sec-Fetch-Site` / `Origin` / `Referer` / constant-time `X-VPP-CSRF` checks, and deferred `Expect: 100-continue` validation.

## Shipped Baseline: v2.1.0 – v2.1.2 (Agentic MCP, Explainable Offline ML, Remediation@1.0, Inventory Compilers, Local Browser GUI & Distro Packaging)

**Status**: Shipped (Unified Agentic MCP + Explainable Offline ML + Minimum-Patch Remediation Optimizer + Automated Inventory Compilers + Zero-Dependency Local Browser GUI + Native Distro/Homebrew Packaging layered cleanly onto the `v2.0.0` / `v2.0.1` Apache-2.0 DuckDB baseline)

- [done] **SSDLC Hardening, Shipped ML Corpus & Quarterly Retraining (`v2.1.2`)** — Shipped reference threat-intel corpus (`src/vulnparse_pin/resources/models/corpus/`) with `--corpus shipped` evaluation, automated quarterly ML retraining pipelines (`.github` & `.gitlab`), Glama MCP quality scoring, shared transactional deferral engine, and contributor SSDLC standards.
- [done] **Supply-Chain Hash Locking, Parser Fuzzing & Non-Prod Rehearsal (`v2.1.1`)** — Coverage-guided Atheris parser fuzzing harness, standalone hash-locked deploy Dockerfile (`examples/deploy/requirements-runtime.txt`), `scripts/check_release_drift.py` zero-drift gate, non-prod release rehearsal workflow, and RPM 4.18+ signing.
- [done] **Agentic MCP Server (`vpp mcp`) & SEP-1865 Workbench UI** — First-party stdlib JSON-RPC 2.0 MCP server (`src/vulnparse_pin/mcp/`) running read-only by default (`VppDatabase(..., read_only=True)`) over `stdio` or hardened `streamable-http` (`127.0.0.1:8765`, non-loopback Bearer via `--auth-token-env` + `hmac.compare_digest`, `Host`/`Origin` DNS-rebinding & CSWSH checks), zero-CDN SEP-1865 `ui://vpp/workbench.html`, and `plugins/vpp-mcp/`.
- [done] **Explainable Offline ML (`ACI@3.0`), EPSS Velocity & Pre-KEV Breakout Detector** — Signed `< 2 MB` pure-Python distilled core models (`aci_v3_core.json`, `pre_kev_v1_core.json`, `.sig.json` SHA-256 / `VP_MODEL_HMAC_KEY` verification) plus optional `[ml]` (`onnxruntime`, MIT) and `[ml-train]` (`scikit-learn`, BSD-3-Clause) extras, `ml.mode: off | shadow | active` (`shadow` default), top-K signed attributions in `score_trace["ml_aci"]`, 90-day `epss_history` velocity slopes, `vpp diff --fail-on pre-kev`, `vpp ml` CLI, and `RunManifest` `ml_governance` sealing.
- [done] **Minimum-Patch-Set Optimizer (`Remediation@1.0`) & Counterfactual Simulator (`vpp simulate`)** — Greedy weighted set-cover optimizer (`remediation_actions` / `remediation_action_findings`), read-only counterfactual simulation via `vpp simulate` and `vpp_simulate_remediation`, QBR Markdown/JSON exports, and standalone zero-CDN `simulator-html`.
- [done] **Automated `assets.yaml` Inventory Compilers, Drift Audit & Shadow Bootstrap (`vpp assets`)** — `vpp assets compile|audit|bootstrap` supporting `auto`, `netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `csv`, and `nmap-xml`, idempotent `--merge`, coverage drift gates (`--fail-on shadow|stale-rules|any`), and Shadow-IT stub generation.
- [done] **Zero-Dependency Local Browser GUI (`vpp gui` & `vpp demo --gui`)** — Core-install localhost browser workbench (`127.0.0.1:8787`, zero Node/Electron/CDN dependencies) unified with MCP `ui://vpp/workbench.html` (`mode="mcp" | "loopback" | "static-simulator"`, 8 tabs including `8. Forensic Triage` with read-only plan preview, safe Markdown/script inspector, live Copy CLI bar, and `--allow-write` kit compile/pack/verify), 256-bit `X-VPP-CSRF`, CSP `frame-ancestors 'none'`, read-only by default, and opt-in `--allow-write` modals.
- [done] **Native Distro Packaging, Homebrew Tap & Supply-Chain Hardening** — Universal self-contained `.deb` (`amd64`, `arm64`) and `.rpm` (`x86_64`, `aarch64`) packages bundling relocatable CPython `3.12.16` and `[ui]` (`textual`) under `/opt/vulnparse-pin`, GPG-signed APT/RPM repos (`https://pkg.vulnparse-pin.com`), Homebrew tap (`QT-Ashley/homebrew-tap-vpp`) with precompiled bottles, build-time man pages and shell completions, 40-char GHA SHA pins, `SHA256SUMS.asc`, and SLSA build provenance.

## Shipped Baseline: v2.0.0 – v2.0.1 (Apache-2.0, DuckDB Workspace & Hardening)

**Status**: Shipped (Clean forward relicense from AGPLv3+ to Apache-2.0 starting at `v2.0.0`; `v2.0.1` production edge-case & security hardening)

- [done] **Apache-2.0 Forward Cut & Zero-Copyleft Runtime** — Relicense `v2.0.0+` to `Apache-2.0` (`v1.0.0–v1.2.2` remain `AGPL-3.0-or-later`); clean-room Apache-2.0 CVSS v2/v3/v4 calculator; streaming `lxml`; PEP 639 wheels, SLSA build provenance, and CycloneDX SBOM generation.
- [done] **DuckDB Local Workspace (`.vpp.db`)** — Persistent columnar workspace with `0o600` POSIX permissions, symlink rejection, Appender bulk ingestion, deterministic cross-scanner deduplication, and parameterized paged queries.
- [done] **Canonical v2 Identity, Streaming Parsers & Dual-Track Scoring (`Scoring@3.0`, `ACI@2.0`, `Triage@2.0`)** — `aid_v2_` / `fid_v2_` identity, 5-tier asset matching, `DecisionsRegistry`, 64 KB `SchemaDetector` (`--allow-large` up to 50 GiB), NVD/EPSS v5/KEV/Exploit-DB/GHSA/OSV enrichment, CISA BOD 26-04 SSVC triage, `DiffEngine`, Decision Defense Dossiers, `RunManifest` v2, and multi-arch OCI container (`ghcr.io/qt-ashley/vulnparse-pin`).

---

## v2.2.1+ — Planned (Community & Upstream Distro Packaging)

- [planned] **Arch AUR, Nix Flake & Kali Upstream Packaging** — Community and upstream distribution channels building on the shipped `.deb`/APT, `.rpm`/DNF, and Homebrew packaging rollout (`PKGBUILDs` for Arch AUR, a reproducible Nix flake, and upstream Kali Linux packaging submission).

---

## v2.3.0+ — Planned (Optional Hosted Multi-User RBAC, Signed Enclave Bundles & GRC Packs)

- [planned] **Optional Hosted Multi-User Auth / RBAC Server** — Opt-in enterprise multi-user authentication and role-based access control layer for shared team deployments, complementing the default zero-server local CLI/GUI/GitOps workflow.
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
