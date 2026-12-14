# ADR-0006: OCSF Cloud Ingestion, Native VEX Governance & Extended Intelligence Seam

- Status: Accepted
- Date: 2026-12-10
- Deciders: Quashawn Ashley
- Tags: parser|enrichment|triage|storage|security|schema|inventory

## Context

VulnParse-Pin `v2.1.x` consolidated 8 infrastructure/container/code/DAST scanner formats alongside NVD, CISA KEV, FIRST EPSS v5, Exploit-DB, GHSA, and OSV, and compiled `assets.yaml` from cloud/CMDB exports (`netbox`, `aws-ec2`, `gcp-compute`, `azure-vm`, `csv`, `nmap-xml`). Enterprise security teams adopting `v2.2.0` faced four remaining ecosystem gaps:

1. **Cloud-native CSPM/CNAPP telemetry:** Cloud security platforms increasingly export findings in **OCSF** (Open Cybersecurity Schema Framework) classes `2002` (Vulnerability Finding) and `2003` (Compliance Finding), often gzip-compressed (`.json.gz`/`.jsonl.gz`) and keyed by AWS ARNs, GCP resource paths, or Azure Resource IDs rather than bare hostnames/IPs.
2. **VEX false-positive suppression without silent KEV bypasses:** Teams receiving vendor **OpenVEX v0.2.0** or **CycloneDX 1.5/1.6 VEX** documents needed native suppression of proven `not_affected` findings, **without** letting unverified or conflicting vendor VEX claims suppress active CISA KEVs, `BOD 26-04` P1 duties, or confirmed `active_dast`/exploit evidence.
3. **Supplemental exploit intelligence without diluting statutory KEV:** Analysts wanted visibility into **VulnCheck KEV++** and **ENISA EUVD** exploitation timelines without conflating them with the statutory CISA KEV catalog required by `BOD 26-04`.
4. **Enterprise CMDB ingestion:** Teams needed offline inventory compilers for **ServiceNow CMDB**, **Qualys CSAM**, and **CrowdStrike Falcon** hosts, plus a minimal zero-dependency collector script.

## Decision

Implement the **OCSF Cloud, VEX Governance, Extended Intel & Enterprise CMDB Seam** across `parsers/`, `core/`, `utils/`, `storage/`, and `scripts/`:

1. **Streaming OCSF Cloud Ingestion (`2002` & `2003`) (`src/vulnparse_pin/parsers/ocsf_parser.py`, `core/id.py`, `core/assets_context.py`)**:
   - `OCSFParser` ingests OCSF Vulnerability Finding (`2002`) and Compliance Finding (`2003`) records across single JSON objects, arrays, envelope wrappers (`findings`, `events`, `records`, `Findings`), JSONL, and bounded gzip streams (`.json.gz`/`.jsonl.gz`).
   - Enforces `BoundedDecompressStream` limits (`512 MiB` default / `50 GiB` with `--allow-large`, `100.0` max compression ratio after `1 MiB` warmup), `64 KiB` gzip schema sniffing, `_MAX_JSON_NESTING_DEPTH = 512`, `_MAX_OCSF_OBJECT_CHARS = 16 MiB`, and strict non-finite JSON constant rejection (`parse_constant`).
   - Correlates AWS ARNs, GCP resource paths, and Azure Resource IDs via `extract_cloud_resource_identity()` / `normalize_cloud_resource_id()` with anti-false-merge guards (`_is_host_like_cloud_resource`, `_SECONDARY_RESOURCE_TYPES`) and scores cloud posture findings under `detection_mode = "cloud_cspm"` (`signal_reliability: 0.85`).
2. **Fail-Closed Native VEX Governance (`src/vulnparse_pin/core/vex.py`, `triage_pass.py`, `storage/schema.sql`)**:
   - Supports `--vex <VEX_FILE>` (repeatable) on `vpp scan` for **OpenVEX v0.2.0** and **CycloneDX 1.5/1.6 VEX** (`MAX_VEX_FILE_BYTES = 32 MiB`, `MAX_VEX_JSON_DEPTH = 128`, symlink/NUL/NaN rejection), persisting normalized statements into `vex_statements` (schema table 16) and aggregate `runs.vex_sha256` into DuckDB and `RunManifest`.
   - Enforces conservative multi-statement precedence (`affected > under_investigation > not_affected > fixed`) and **fail-closed `not_affected` validation**: a `not_affected` claim suppresses risk **only** when both a valid `justification` (from `VALID_VEX_JUSTIFICATIONS`) and a non-empty `impact_statement` are present (otherwise marked `advisory_incomplete` and kept active).
   - **Statutory & Active-Evidence Conflict Override (`VEX_CONFLICT_OVERRIDE`):** If a `not_affected` statement targets a finding that is in **CISA KEV** (`cisa_kev_active`), would trigger **`BOD 26-04` P1** (`bod_26_04_p1_statutory`), or has **`active_dast` / `exploit_evidence`** (`active_dast_or_exploit_evidence`), `VexRegistry.evaluate_finding()` refuses suppression (`suppress=False`, `effective_status="conflict_override"`), keeps the finding active, and appends a hash-chained `VEX_CONFLICT_OVERRIDE` event to `ledger_events`.
3. **Extended Threat-Intel Overlays (`src/vulnparse_pin/utils/vulncheck_euvd.py`, `vpp intel`)**:
   - Adds offline snapshot ingestion (`--vulncheck-kev`, `--euvd`, JSON/JSONL/CSV up to `64 MiB`) and opt-in pinned-IP HTTPS sync (`--vulncheck-online` via `--vulncheck-token-env`, `--euvd-online`; blocked under `--offline`) backed by an owner-only `0o600` SQLite cache (`vulncheck_euvd_cache.sqlite3`) with `.sig.json` SHA-256 / optional HMAC verification.
   - Persists `in_vulncheck_kev`, `vulncheck_ransomware`, `euvd_id`, `euvd_exploited`, and `euvd_score` in `enrichment_snapshots`.
   - Preserves strict statutory separation: **`BOD 26-04` triage continues using CISA KEV exclusively** (`in_kev`); `compute_extended_intel_bonus()` applies bounded supplemental scoring (`VULNCHECK_KEV_BONUS = 1.5`, `EUVD_EXPLOITED_BONUS = 1.0`, capped at `MAX_EXTENDED_INTEL_BONUS = 1.5`) without double-counting CISA KEV or Exploit-DB.
4. **Enterprise CMDB Compilers & Standalone Snapshot Collector (`src/vulnparse_pin/core/inventory_compiler.py`, `scripts/pull_cmdb_snapshot.py`)**:
   - Extends `vpp assets compile --source` with `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, and `crowdstrike-hosts-json` (`_MAX_INVENTORY_BYTES = 64 MiB`, XML entity/prolog hardening, ANSI stripping, and idempotent `--merge`).
   - Ships `scripts/pull_cmdb_snapshot.py` using strictly Python 3.11+ stdlib (`--provider servicenow|qualys|crowdstrike`), DNS-pinned IP SSRF guards, zero redirect following, `128 MiB` response caps, and atomic `0o600` file writes.

## Alternatives Considered

1. **Let any VEX `not_affected` statement suppress findings unconditionally (including KEV or active DAST)**:
   - *Pros:* Simpler triage pass.
   - *Cons:* Creates a dangerous compliance and security bypass where an outdated or overly broad vendor VEX document hides an actively exploited CISA KEV or DAST-confirmed exposure.
2. **Fold VulnCheck KEV++ directly into `enrichment_snapshots.in_kev`**:
   - *Pros:* Fewer database columns.
   - *Cons:* Violates CISA BOD 26-04 audit semantics, which strictly define statutory P1/3-day/14-day obligations around the official CISA KEV catalog.

## Consequences

**Positive:**
1. Cloud posture exports (OCSF `2002`/`2003`, `.json.gz`), vendor VEX attestations, supplemental exploit feeds, and enterprise CMDBs integrate cleanly into the offline DuckDB workspace.
2. `VEX_CONFLICT_OVERRIDE` turns VEX disagreements with active runtime/KEV evidence into auditable ledger proof rather than silent blind spots.
3. `BOD 26-04` compliance stays strictly faithful to CISA KEV while non-statutory prioritization benefits from VulnCheck KEV++ and ENISA EUVD signals.

**Negative:**
1. Expands `schema.sql` with `vex_statements`, `runs.vex_sha256`, `triage_decisions.vex_*`, and `enrichment_snapshots` VulnCheck/EUVD columns (`17` tables total in `v2.2.0` alongside `remediation_handoffs` and `triage_runs`).
2. `not_affected` VEX statements missing `justification` or `impact_statement` will not suppress findings (`advisory_incomplete`)—by design, requiring teams to supply complete VEX metadata.

## Compatibility & Licensing Impact

- Classification: `additive`
- Affected contracts: `schema.sql` (`17` tables; auto-migrated cleanly for existing DBs), `OCSFParser` (`ocsf-2002`/`ocsf-2003` detection, `cloud_cspm: 0.85`), `vpp scan --vex`, `vpp scan` / `vpp intel sync` `--vulncheck-kev` / `--euvd`, `vpp assets compile --source servicenow-json|qualys-asset-xml|qualys-asset-json|crowdstrike-hosts-json`, `VEX_CONFLICT_OVERRIDE` ledger reason code, and `runs.vex_sha256` in `RunManifest`.
- Clean-room Apache-2.0 dependency compliance verified: `yes` (pure Python stdlib + existing core Apache-2.0/MIT/BSD deps).
- Migration guidance: Additive flags (`--vex`, `--vulncheck-kev`, `--euvd`) are opt-in; existing `v2.0.x`/`v2.1.x` workspaces auto-migrate cleanly or operate read-only with `information_schema` fallbacks.

## Test and Validation Plan

1. **Contract & schema tests**: OCSF `2002`/`2003` + `.json.gz` parsing and cloud ARN/GCP/Azure asset correlation; OpenVEX v0.2.0 and CycloneDX 1.5/1.6 VEX ingestion, suppression, incomplete `not_affected`, and `VEX_CONFLICT_OVERRIDE` ledger events; VulnCheck/EUVD scoring & `BOD 26-04` isolation; ServiceNow/Qualys/CrowdStrike CMDB compilation (`tests/test_ocsf_parser.py`, `tests/test_vex_governance.py`, `tests/test_vulncheck_euvd.py`, `tests/test_cmdb_compilers.py`).
2. **Security / adversarial tests**: Gzip decompression ratio bombs (`BoundedDecompressStream`), 512-depth OCSF and 128-depth VEX JSON bombs, NaN/Inf rejection, symlinked VEX/snapshot/cache rejection, SSRF/redirect blocking on online VulnCheck/EUVD and `pull_cmdb_snapshot.py`, and XML DOCTYPE/ENTITY rejection (`tests/test_ocsf_parser.py`, `tests/test_vex_governance.py`, `tests/test_vulncheck_euvd.py`, `tests/test_cmdb_compilers.py`).
3. **Runtime verification**: OCSF (`3/3`) and VEX (`2/2`) extension gates passing inside `benchmarks/accuracy/run_accuracy_suite.py` (`accuracy_scorecard.json`).

## Rollout and Rollback

- **Rollout:** Shipped enabled in `v2.2.0`; OCSF formats auto-detect on `vpp scan`, while VEX, VulnCheck KEV++, ENISA EUVD, and new CMDB sources activate via explicit CLI flags.
- **Rollback:** Omit `--vex`, `--vulncheck-kev`, and `--euvd`; core 8-scanner parsing, CISA KEV, EPSS v5, and NVD scoring are completely unaffected.

## References

- [Input Scan Schemas](../Input_Scan_Schemas.md)
- [Enrichment Deep Dive](../Enrichment%20Deep%20Dive.md)
- [Accuracy and Validation Benchmarks](../Accuracy%20and%20Validation%20Benchmarks.md)
- [ADR-0002: Enrichment Seam Contract](ADR-0002-enrichment-seam.md)
- [ADR-0005: Remediation Handoff & Zero-Server GitOps Seam](ADR-0005-remediation-handoff-and-gitops.md)
