# Known Limitations

This document records current architectural boundaries, operational constraints, and planned post-`v2.2.0` capabilities for VulnParse-Pin **v2.2.0** (`Apache-2.0`).

## Assistive Decision-Support & Independent Validation Notice

> **IMPORTANT — No Guarantee of Non-Compromise, Unexploitability, or Compliance:**
> VulnParse-Pin is designed strictly as an **assistive operational guide** to help security and engineering teams prioritize, investigate, and document vulnerability decisions faster. It is **not** a substitute for independent analyst validation, continuous EDR/SIEM monitoring, live threat hunting, or formal incident response:
>
> - **Forensic triage verdicts are bounded checks, not proof of cleanliness:** A `CLEAN_NO_IOC_DETECTED` verdict confirms only that none of the configured playbook IOC rules matched the bounded artifacts collected at that moment in time. Novel, stealthy, kernel-level, in-memory, or out-of-scope attacker activity may evade static log/process checks.
> - **Scores, SSVC tiers, ML routing, and What-If simulations depend on your inputs:** Scanner coverage gaps, stale `assets.yaml` exposure rules, or uncalibrated thresholds will directly affect prioritization and remediation groupings.
> - **Good defaults, meant to be customized:** VulnParse-Pin's defaults provide a practical baseline, while remaining highly configurable (`config.yaml`, `scoring.json`, `tn_triage.json`, `assets.yaml` / `assets.d/`, `decisions.yaml` / `decisions.d/`, `--ml-mode`, and custom `--playbook-dir` playbooks) so teams can align outputs with their own organizational priorities and risk tolerance.

## Honest Network & Operational Reachability Boundary

VulnParse-Pin's reachability and exposure model is grounded in **network & deployment context** — specifically:

- Confirmed open TCP/UDP ports from supplementary Nmap XML (the Nmap ingestion pass),
- Operator-declared `internet_facing`, `criticality`, `cidrs`, `aliases`, and `tags` from `assets.yaml` (asset-context matching), and
- Deterministic `ACI@2.0` signal inference (`aci_signals`), signal reliability weighting (`detection_mode`), and `v2.1.0` explainable offline ML (`ACI@3.0` capability/negation attributions & Pre-KEV momentum in `ml.mode: shadow` by default).

VulnParse-Pin does **not** perform static AST source-code call-graph reachability analysis (determining whether a vulnerable dependency function is invoked by application code) or eBPF/kernel runtime execution tracing. Accordingly, `static_sast` findings carry a `0.55` `signal_reliability` weight and an explicit `static_sast_p1_cap` guardrail that strictly overrides ML uplift unless corroborated by high-confidence exposure/severity context.

## Parser & Input Boundaries

- **Production vs. experimental parsers:** Production workflows should use `nessus-xml`, `openvas-xml`, `qualys-xml`, `nmap-xml`, `sarif-2.1.0`, `nuclei-jsonl`, `nessus-csv`, or `qualys-csv`. The legacy JSON fallbacks (`openvas-json`, `nessus-json`) remain `experimental` and `deprecated`.
- **Size guardrails:** File input validation caps scanner inputs at **500 MiB** by default (**50 GiB** with `--allow-large`), JSONL lines at **8 MiB**, XML prologs at **1 MiB**, CSV fields at **32 MiB**, and OCSF `.gz` decompressed streams at **512 MiB** by default (**50 GiB** with `--allow-large`, `100.0x` max compression ratio after `1 MiB` warmup).
- **Vendor export nuances & Nmap port-only XML:** Qualys CSV exports with more than 25 non-empty metadata preamble lines before the real header row are rejected; port-only Nmap XML passed positionally (`vpp scan nmap.xml`) produces `Informational` port exposure findings rather than CVE risk (use `--nmap nmap.xml` alongside primary scanners for exposure context). See [Detection and Parsing — Vendor Export Nuances](Detection%20and%20Parsing.md#vendor-export-nuances) for Nessus Plugin `19506`, CVSS v4.0/v3.x/v2.0 precedence, and Qualys schema details.
- **Custom scanner exports:** Vendor-customized XML/CSV schemas outside standard scanner fields may drop malformed rows or fall back to sentinel markers (`SENTINEL:No_Description`, `SENTINEL:Vector_Unavailable`).

## Enrichment & Threat-Intel Boundaries

- **CVE vs. non-CVE enrichment depth:** Track A (`cve_threat`) receives full NVD/CNA/EPSS v5/KEV/Exploit-DB/GHSA/OSV/VulnCheck/EUVD hydration. Non-CVE findings (`exposure_weakness`, Track B) rely on scanner severity, CWEs, structured tags, PURL advisory matching (where applicable), and `ACI@2.0` signals.
- **Online vs. air-gapped sync:** Online feed refreshes (`vpp intel sync` or online `vpp scan`) require outbound HTTPS access to CISA, FIRST, NVD, GitLab/Exploit-DB, GitHub (`VP_GHSA_TK` / `GITHUB_TOKEN`), VulnCheck (`--vulncheck-online` / `VULNCHECK_API_TOKEN`), or ENISA (`--euvd-online`). Air-gapped enclaves must pre-seed signed caches and run with `--offline` (and `--osv` / `--ghsa <path>` / `--nvd <path>` / `--vulncheck-kev <path>` / `--euvd <path>` as needed).
- **No Shodan live API:** Automated Shodan enrichment is not included in `v2.2.0`.
- **Explainable ML calibration scope:** Bundled `aci_v3_core`, `pre_kev_v1_core`, and `triage_archetype_v1_core` weights provide deterministic offline Platt-calibrated baselines trained on open/synthetic corpora (`benchmarks/ml/scorecard.json` and `triage_archetype_reference.jsonl`); `ml.mode` defaults to `shadow` on `vpp scan` so `v2.0.x` numeric scores are unchanged until operators evaluate or recalibrate on local corpora (`vpp ml eval` / `vpp ml calibrate`) and opt into `active` (while `vpp triage plan` defaults `--ml-mode active` for playbook archetype routing with `0.65` confidence fallback). Pre-KEV velocity requires historical observations accumulated in `epss_history` across syncs (zero-prior cold snapshots report zero trailing delta).
- **MCP write tools require opt-in:** `vpp mcp` runs strictly read-only (`read_only=True`) over 8 inspection/simulation tools by default (including `vpp_list_triage_runs`); the 5 write tools (`vpp_scan_and_diff`, `vpp_propose_deferral`, `vpp_export_dossier`, `vpp_create_handoff`, `vpp_create_triage_plan`) remain disabled unless `--allow-write` is supplied (and can be further narrowed via `--mcp-scopes read,export,handoff,defer,scan,triage`). Non-loopback `streamable-http` refuses startup unless `--auth-token-env` specifies a 16+ character secret (and requires explicit `--allowed-host`, rejecting wildcard `0.0.0.0`/`::` host headers).
- **Edge appliance manual DFIR & triage bundle bounds:** The 3 shipped edge appliance playbooks (Fortinet FortiOS, Palo Alto PAN-OS, Ivanti Connect Secure) operate in `execution_mode: appliance_manual`, emitting vendor-guided collection instructions rather than host shell scripts. `vpp triage pack` and `vpp triage verify` enforce archive bounds (`512 MiB` archive, `1 GiB` extracted, `4,096` ingested artifacts / `4,160` sealed bundle files, `25.0:1` compression ratio, `32 MiB` manifest) and `--hash-only-artifacts` omits raw payloads while still sealing digests.
- **No hosted multi-user auth/RBAC server in `v2.2.0` (`vpp gui` & static `simulator-html` scope):** `vpp gui` is a single-operator local HTTP workbench serialized through the local GUI command execution lock over a local `.vpp.db` file and is read-only by default (requiring `--allow-write` for deferral, Shadow-IT promotion, and handoff modals, and `--auth-token-env` for non-loopback binds); it is **not** a hosted multi-user SaaS portal or RBAC server. Exported `simulator-html` (`vpp.simulator.v1`) is a point-in-time, offline read-only snapshot for client-side what-if exploration and does not write back to `.vpp.db`, `decisions.yaml`, or `assets.yaml`.

## Storage, Auditability, Concurrency, & Platform Semantics

- **Single-pass vs. post-export `dossier.html` RunManifest seal:** Single-pass `vpp scan` / `vpp demo` outputs write `dossier.html` before `RunManifest` computes `output_hashes`, so inline dossiers show `Pending post-export RunManifest seal (see runmanifest.json)` (preventing circular SHA-256 self-hashing). Run `vpp export --db .vpp.db --format dossier-html -o dossier.html` after the scan to embed the sealed `sha256:...` digest.
- **`--enforce-root-read` with `$PWD` scans:** Without `--portable` (`-P`), the file permission and path-safety handler sets the root directory to the OS user data directory (`~/.local/share/VulnParse-Pin/`), so `--enforce-root-read` rejects files under `$PWD`. Pair `--enforce-root-read` with `--portable` when scanning or verifying files under `$PWD`.
- **DuckDB single-writer locking:** `.vpp.db` is a local columnar workspace optimized for single-process writes (`vpp scan`, `vpp defer`, `vpp diff`); avoid running concurrent writers against the same `.vpp.db` file simultaneously.
- **OS permission parity:** POSIX `0o600`/`0o700` file and directory mode enforcement and `umask` hardening apply on Linux and macOS. Windows deployments rely on OS NTFS ACLs rather than `chmod` bits.

## Planned Capabilities (`v2.3+`)

> [!NOTE]
> Capabilities previously planned for `v2.2`—including **OpenVEX v0.2.0 & CycloneDX 1.5/1.6 VEX ingestion (`--vex`)**, **VulnCheck KEV++ & ENISA EUVD overlays**, **ServiceNow / Qualys Asset / CrowdStrike CMDB adapters** (`servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json` + `scripts/pull_cmdb_snapshot.py`), **OCSF cloud ingestion (`2002`/`2003`)**, **zero-server `assets.d/` / `decisions.d/` GitOps overlays**, and **`RemediationHandoff@1.0` closed-loop verification**—shipped in **`v2.2.0`**.

Per [ROADMAP.md](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/ROADMAP.md), the following capabilities remain planned for `v2.3` and beyond and are not part of `v2.2.0`:

- **`v2.3` — Cosign OCI signatures & pre-built air-gapped wheelhouse tarballs** (`release.yml` publishes attested multi-arch `ghcr.io/qt-ashley/vulnparse-pin` images; Cosign container signatures and bundled release wheelhouse archives remain planned for `v2.3`)
- **`v2.3` — `vpp bundle` signed offline evidence/intel archives**
- **`v2.3` — Federal GRC export profiles** (native eMASS and FedRAMP POA&M templates)
- **`v2.3` — Multi-run SLA burn-down analytics, ticketing (Jira/ServiceNow), and SIEM/chat adapters** (Splunk HEC, OpenSearch, Slack, Teams, PagerDuty)
- **Hosted multi-user auth/RBAC server & live continuous CMDB daemons:** Out of scope for `v2.2.0` (which uses local operator CLI/GUI/MCP execution and GitOps PR fragment workflows).

## Related pages

- [Architecture](Architecture.md)
- [Threat Model](Threat%20Model.md)
- [Detection and Parsing](Detection%20and%20Parsing.md)
- [Enrichment Deep Dive](Enrichment%20Deep%20Dive.md)
- [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)
