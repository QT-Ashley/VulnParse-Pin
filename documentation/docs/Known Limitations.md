# Known Limitations

This document records current architectural boundaries, operational constraints, and planned post-`v2.1.0` capabilities for VulnParse-Pin v2.1.0 (`Apache-2.0`).

## Honest Network & Operational Reachability Boundary

VulnParse-Pin's reachability and exposure model is grounded in **network & deployment context** — specifically:

- Confirmed open TCP/UDP ports from supplementary Nmap XML (`NmapAdapterPass`),
- Operator-declared `internet_facing`, `criticality`, `cidrs`, `aliases`, and `tags` from `assets.yaml` (`AssetContextMatcher`), and
- Deterministic `ACI@2.0` signal inference (`aci_signals`), signal reliability weighting (`detection_mode`), and `v2.1.0` explainable offline ML (`ACI@3.0` capability/negation attributions & Pre-KEV momentum in `ml.mode: shadow` by default).

VulnParse-Pin does **not** perform static AST source-code call-graph reachability analysis (determining whether a vulnerable dependency function is invoked by application code) or eBPF/kernel runtime execution tracing. Accordingly, `static_sast` findings carry a `0.55` `signal_reliability` weight and an explicit `static_sast_p1_cap` guardrail that strictly overrides ML uplift unless corroborated by high-confidence exposure/severity context.

## Parser & Input Boundaries

- **Production vs. experimental parsers:** Production workflows should use `nessus-xml`, `openvas-xml`, `qualys-xml`, `nmap-xml`, `sarif-2.1.0`, `nuclei-jsonl`, `nessus-csv`, or `qualys-csv`. The legacy JSON fallbacks (`openvas-json`, `nessus-json`) remain `experimental` and `deprecated`.
- **Size guardrails:** `FileInputValidator` caps scanner inputs at **500 MiB** by default (**50 GiB** with `--allow-large`), JSONL lines at **8 MiB**, XML prologs at **1 MiB**, and CSV fields at **32 MiB**.
- **Vendor export nuances & Nmap port-only XML:** Qualys CSV exports with more than 25 non-empty metadata preamble lines before the real header row are rejected; port-only Nmap XML passed positionally (`vpp scan nmap.xml`) produces `Informational` port exposure findings rather than CVE risk (use `--nmap nmap.xml` alongside primary scanners for exposure context). See [Detection and Parsing — Vendor Export Nuances](Detection%20and%20Parsing.md#vendor-export-nuances) for Nessus Plugin `19506`, CVSS v4.0/v3.x/v2.0 precedence, and Qualys schema details.
- **Custom scanner exports:** Vendor-customized XML/CSV schemas outside standard scanner fields may drop malformed rows or fall back to sentinel markers (`SENTINEL:No_Description`, `SENTINEL:Vector_Unavailable`).

## Enrichment & Threat-Intel Boundaries

- **CVE vs. non-CVE enrichment depth:** Track A (`cve_threat`) receives full NVD/CNA/EPSS v5/KEV/Exploit-DB/GHSA/OSV hydration. Non-CVE findings (`exposure_weakness`, Track B) rely on scanner severity, CWEs, structured tags, PURL advisory matching (where applicable), and `ACI@2.0` signals.
- **Online vs. air-gapped sync:** Online feed refreshes (`vpp intel sync` or online `vpp scan`) require outbound HTTPS access to CISA, FIRST, NVD, GitLab/Exploit-DB, or GitHub (`VP_GHSA_TK` / `GITHUB_TOKEN`). Air-gapped enclaves must pre-seed signed caches and run with `--offline` (and `--osv` / `--ghsa <path>` / `--nvd <path>` as needed).
- **No Shodan live API:** Automated Shodan enrichment is not included in `v2.1.0`.
- **Explainable ML calibration scope:** Bundled `aci_v3_core` and `pre_kev_v1_core` weights provide deterministic offline Platt-calibrated baselines trained on open/synthetic corpora (`benchmarks/ml/scorecard.json`); `ml.mode` defaults to `shadow` so `v2.0.x` numeric scores are unchanged until operators evaluate or recalibrate on local corpora (`vpp ml eval` / `vpp ml calibrate`) and opt into `active`. Pre-KEV velocity requires historical observations accumulated in `epss_history` across syncs (zero-prior cold snapshots report zero trailing delta).
- **MCP write tools require opt-in:** `vpp mcp` runs strictly read-only (`read_only=True`) over 7 inspection/simulation tools by default; `vpp_scan_and_diff`, `vpp_propose_deferral`, and `vpp_export_dossier` remain disabled unless `--allow-write` is supplied. Non-loopback `streamable-http` refuses startup unless `--auth-token-env` specifies a 16+ character secret.
- **Browser GUI (`vpp gui`) & static `simulator-html` scope:** `vpp gui` is a single-operator local HTTP workbench serialized through `_exec_lock` over a local `.vpp.db` file and is read-only by default (requiring `--allow-write` for deferral/asset promotion modals and `--auth-token-env` for non-loopback binds); it is not a multi-user SaaS portal. Exported `simulator-html` (`vpp.simulator.v1`) is a point-in-time, offline read-only snapshot for client-side what-if exploration and does not write back to `.vpp.db`, `decisions.yaml`, or `assets.yaml`.

## Storage, Auditability, Concurrency, & Platform Semantics

- **Single-pass vs. post-export `dossier.html` RunManifest seal:** Single-pass `vpp scan` / `vpp demo` outputs write `dossier.html` before `RunManifest` computes `output_hashes`, so inline dossiers show `Pending post-export RunManifest seal (see runmanifest.json)` (preventing circular SHA-256 self-hashing). Run `vpp export --db .vpp.db --format dossier-html -o dossier.html` after the scan to embed the sealed `sha256:...` digest.
- **`--enforce-root-read` with `$PWD` scans:** Without `--portable` (`-P`), `PermFileHandler` sets `root_dir` to the OS user data directory (`~/.local/share/VulnParse-Pin/`), so `--enforce-root-read` rejects files under `$PWD`. Pair `--enforce-root-read` with `--portable` when scanning or verifying files under `$PWD`.
- **DuckDB single-writer locking:** `.vpp.db` is a local columnar workspace optimized for single-process writes (`vpp scan`, `vpp defer`, `vpp diff`); avoid running concurrent writers against the same `.vpp.db` file simultaneously.
- **OS permission parity:** POSIX `0o600`/`0o700` file and directory mode enforcement and `umask` hardening apply on Linux and macOS. Windows deployments rely on OS NTFS ACLs rather than `chmod` bits.

## Planned Capabilities (`v2.2` – `v2.3`)

Per [ROADMAP.md](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/ROADMAP.md), the following capabilities are planned for `v2.2` and `v2.3` and are not part of `v2.1.0`:

- **`v2.2` — OpenVEX & CycloneDX VEX ingestion** (`not_affected`, `affected`, `fixed`, `under_investigation` fed into `Triage@2.0` and Dossiers)
- **`v2.2` — Extended threat-intel overlays** (VulnCheck KEV++ and ENISA EUVD regional advisories)
- **`v2.2` — Live CMDB / SaaS inventory connectors:** Offline compilers for **AWS EC2, GCP Compute, Azure VM, NetBox JSON/CSV, generic CSV, and Nmap XML** shipped in `v2.1.0` via `vpp assets compile|audit|bootstrap`; live ServiceNow and SaaS API connectors remain outside `v2.1.0` scope and are planned for `v2.2`.
- **`v2.3` — Cosign OCI signatures & pre-built air-gapped wheelhouse tarballs** (`release.yml` publishes attested multi-arch `ghcr.io/qt-ashley/vulnparse-pin` images; Cosign container signatures and bundled release wheelhouse archives remain planned for `v2.3`)
- **`v2.3` — `vpp bundle` signed offline evidence/intel archives**
- **`v2.3` — Federal GRC export profiles** (native eMASS and FedRAMP POA&M templates)
- **`v2.3` — Multi-run SLA burn-down analytics, ticketing (Jira/ServiceNow), and SIEM/chat adapters** (Splunk HEC, OpenSearch, Slack, Teams, PagerDuty)

## Related pages

- [Architecture](Architecture.md)
- [Threat Model](Threat%20Model.md)
- [Detection and Parsing](Detection%20and%20Parsing.md)
- [Enrichment Deep Dive](Enrichment%20Deep%20Dive.md)
- [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)
