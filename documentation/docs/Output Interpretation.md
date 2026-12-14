# Output Interpretation

This guide explains how to generate, read, and interpret all VulnParse-Pin **v2.2.0** (`Apache-2.0`) output artifacts across the 14-subcommand CLI (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `simulate`, `assets`, `triage`).

## v2.2.0 Output Artifact Types

| Artifact | CLI Flag / Command | Purpose |
| --- | --- | --- |
| **DuckDB Workspace** | `vpp scan --db workspace.vpp.db ...` *(default `.vpp.db`)* | Persistent 17-table columnar workspace (`runs`, `assets`, `asset_aliases`, `findings`, `finding_evidence`, `finding_cves`, `enrichment_snapshots`, `aci_signals`, `scores`, `triage_decisions`, `diff_events`, `ledger_events`, `remediation_actions`, `remediation_action_findings`, `remediation_handoffs`, `vex_statements`, `triage_runs`) |
| **Decision Defense Dossier** | `--output-dossier PATH`, `--output-html PATH`, or `vpp export --format dossier-md\|dossier-html` | Audit-ready HTML & Markdown explanation of why findings were prioritized, suppressed via VEX (`vex_not_affected`), overridden (`VEX_CONFLICT_OVERRIDE`), deferred, invalidated, or deprioritized |
| **Executive Client Roadmap** | `--output-md PATH` or `vpp export --format roadmap-md\|roadmap-html` | Leadership & engineering roadmap grouped by SLA bucket, asset owner, quick wins, and shadow assets |
| **Remediation Plan (`Remediation@1.0`)** | `vpp export --format remediation-json\|remediation-md` | Ranked minimum-patch-set actions (`remediation.v1` JSON or Markdown) grouping findings into `upgrade_package`, `rebuild_image`, `remediate_service`, and `fix_code_location` |
| **Remediation Handoff & Agent-PR Bundle** | `vpp export --format handoff-json\|agent-pr-bundle` | Cryptographically sealed `RemediationHandoff@1.0` contract (`handoff.json`) and PR bundle (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, `SHA256SUMS`), verifiable on re-scan via `vpp diff --verify-handoff` |
| **BOD 26-04 Forensic Triage Kit & Evidence Bundle** | `vpp triage plan\|pack\|verify` | Pre-patch `TriagePlan@1.0` collection kit (`triage_plan.json`, `PLAYBOOK.md`, `SHA256SUMS`, `.ps1`/`.sh` collectors, `guides/`) and sealed `TriageEvidenceManifest@1.0` bundle (`CLEAN_NO_IOC_DETECTED` / `SUSPICIOUS_ESCALATE_IR` / `INCONCLUSIVE_MISSING_ARTIFACTS`) |
| **Counterfactual Simulation & Simulator HTML** | `vpp simulate --output-md\|--output-json\|--output-html` or `vpp export --format simulator-html` | What-if risk reduction memos (QBR/outbrief Markdown, JSON, or zero-CDN offline `vpp.simulator.v1` interactive HTML) |
| **Asset Inventory Audit** | `vpp assets audit --output-md PATH` / `--json` | Coverage %, `shadow_assets`, `unknown_exposure_assets`, and `stale_rules` report |
| **PR Diff Comment** | `vpp diff --output-pr-comment PATH` *(or `--output-md PATH`)* | Concise CI pull-request delta summary, Pre-KEV signal check, and stale-assumption alert |
| **Normalized JSON** | `--output PATH` (`-o`, `--output-json`) or `vpp export --format json` | Streaming machine-readable output (`Scoring@3.0`, `ACI@2.0`, `Triage@2.0`, `score_trace` with `ml_aci`) |
| **CSV** | `--output-csv PATH` (`-oC`) + `--csv-profile full\|analyst\|audit` or `vpp export --format csv` | Formula-sanitized spreadsheet export (`full`, `analyst`, or `audit`) |
| **RunManifest v2** | `--output-runmanifest PATH` (`-oRM`) + `vpp verify <manifest>` | Tamper-evident provenance, output SHA-256 digests, ML governance (`model_hashes`), and hash-chained `ledger_events` |
| **6-Artifact Bundle** | `vpp scan ... --output-all <BASENAME>` (`-oA`) | Emits JSON, CSV, Executive Roadmap MD, Technical/Dossier MD, Dossier MD+HTML bundle, and RunManifest v2 in one command |
| **Signed Webhooks** | `config.yaml` (`webhook.*`) / `--webhook-endpoint` / `--webhook-oal-filter` | HMAC-SHA256 signed HTTPS completion event with retry & local spooling |

---

## `--output-all` (`-oA`) Bundle

Running:

```bash
vpp scan scan.nessus --profile bod-26-04 --db workspace.vpp.db --output-all out/prod_scan
```

produces:

- `out/prod_scan.json` — Normalized DuckDB JSON export
- `out/prod_scan.csv` — CSV export (default `--csv-profile full`)
- `out/prod_scan_summary.md` — Executive Client Roadmap Markdown (`executive_markdown`)
- `out/prod_scan_technical.md` — Decision Defense Dossier Markdown (`technical_markdown`)
- `out/prod_scan_dossier.md` & `out/prod_scan_dossier.html` — Decision Defense Dossier bundle (`dossier_markdown`, `dossier_html`) *(unless `--output-html` overrides the HTML path)*
- `out/prod_scan_runmanifest.json` — RunManifest v2 recording SHA-256 digests for all 6 written artifact keys (`json`, `csv`, `executive_markdown`, `technical_markdown`, `dossier_markdown`, `dossier_html`)

---

## Decision Defense Dossier (`dossier.html`, `dossier.md`)

Export on demand from `.vpp.db` for a full run or a single finding:

```bash
vpp export --db workspace.vpp.db --format dossier-html --output out/dossier.html
vpp export --db workspace.vpp.db --format dossier-md --finding-id fid_v2_... --output out/finding_dossier.md
```

### Structure and Interpretation

1. **Executive Posture Snapshot:** Total findings split by Track A (`cve_threat`) vs Track B (`exposure_weakness`), prioritized count, validly deferred/accepted/mitigated and `vex_not_affected` counts, `VEX_CONFLICT_OVERRIDE` count, invalidated deferrals, CISA KEV count, and unmatched shadow assets.
2. **Why Prioritized:** Lists active prioritized findings (`P1`, `P1B`, `P2`) and any **invalidated deferrals**, showing:
   - Triage tier, SLA (`3-day + Forensic Triage`, `14-day`, `60-day`, `Fix on Upgrade`), SSVC action (`Act`, `Attend`, `Track*`, `Track`), and `ssvc_path`
   - Track, operational score (`0–10`), raw score (`0–16`), risk band, `detection_mode`, `signal_reliability`, and `(SAST P1-Cap Guardrail Applied)` when triggered
   - Effective CVSS score, version (`2.0`/`3.0`/`3.1`/`4.0`), and provenance (`NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing`)
   - EPSS v5 (`probability / percentile`), CISA KEV metadata (`date_added`, `due_date`, `ransomware`), VulnCheck KEV++ / ENISA EUVD overlay flags, `verified_exploit`, and `heuristic_exploit_mention`
   - `ACI@2.0` capabilities, chains, confidence, and uplift
   - `score_breakdown` and cross-scanner `finding_evidence` provenance (`source_count`, `is_deduplicated`)
3. **Why Deprioritized / Deferred / VEX Suppressed:**
   - **Invalidated Deferrals & Stale-Assumption Alerts:** Findings whose `decisions.yaml` / `decisions.d/` predicates failed (`expired`, `kev_flipped`, `epss_exceeded`, `epss_percentile_exceeded`, `exposure_flipped`, `cvss_exceeded`, or BOD 26-04 3-day forensic waiver checks `forensic_triage_missing`, `forensic_triage_unregistered`, `forensic_triage_not_clean`, `forensic_triage_digest_mismatch`, `forensic_triage_scope_mismatch`).
   - **VEX Conflict Overrides (`VEX_CONFLICT_OVERRIDE`):** Vendor `not_affected` claims overridden fail-closed because CISA KEV, `BOD 26-04` P1, `active_dast`, or `exploit_evidence` contradicted the suppression claim (findings remain active).
   - **Validly Deferred / Risk-Accepted / Mitigated & `vex_not_affected` Findings:** Documented governance suppressions with owner, expiration, and rationale—or verified OpenVEX/CycloneDX `not_affected` statements (`justification` + `impact_statement`).
   - **Threat-Evidence & Exposure Deprioritized Findings:** Explains why findings—including `CVSS >= 7.0` or High/Critical scanner severity—were placed in non-urgent tiers (`deprioritization_reasons`).
     - **Active `default`-profile `P3` deprioritization:** Under `--profile default`, active `P3` (`60-day`, `Track*`) and `P4` (`Fix on Upgrade`, `Track`) findings are excluded from the prioritized table (`is_prioritized = False`) and appear in this deprioritized section with their exact rationale (e.g., low EPSS, not in CISA KEV, internal/non-exposed asset, or static SAST reliability weighting). Under `--profile bod-26-04`, `P2` (`60-day`, `Attend`) is prioritized while `P3`/`P4` (`Fix on Upgrade`, `Track`) are deprioritized.
4. **Auditor-Defense Compliance Framing:** Maps prioritization and deferral auditability to **PCI DSS v4.0.1 (Requirements 6.3.1 & 11.3.1)** and **CISA BOD 26-04 / SSVC**.
5. **Shadow / Unmatched Asset Disclosure:** Surfaces `inventory_status = 'unmatched_shadow'` hosts observed in scan or Nmap output that did not match `assets.yaml`.

### Pre-Seal vs Post-Export RunManifest Seal

- **During `vpp scan --output-all`:** `dossier.md` and `dossier.html` are written *before* `build_runmanifest_from_db()` seals the final `manifest_digest` (because `RunManifest` hashes the written dossier files!). Accordingly, dossiers generated inline during `vpp scan` display:
  `Pending post-export RunManifest seal (see runmanifest.json)`.
- **Post-export (`vpp export`):** Once `vpp scan` finishes, `runs.manifest_digest` is persisted in `.vpp.db`. Running `vpp export --db workspace.vpp.db --format dossier-html` (or `dossier-md`) afterwards embeds the sealed `sha256:...` digest directly in the dossier header and footer.

---

## Executive Client Roadmap (`executive_roadmap.html`, `executive_roadmap.md`)

Generate an executive & remediation-owner roadmap from `.vpp.db`:

```bash
vpp export --db workspace.vpp.db --format roadmap-html --output out/executive_roadmap.html
vpp export --db workspace.vpp.db --format roadmap-md --output out/executive_roadmap.md
```

Includes run KPIs, **SLA Bucket Roadmap** (`3-day + Forensic Triage`, `14-day`, `60-day`, `Fix on Upgrade` excluding validly suppressed findings), **Owner-Grouped Remediation Batches**, **Top Quick-Win Fixes**, **Shadow Assets**, and **Invalidated Deferrals**. All HTML outputs use Jinja2 `autoescape` with zero external CDN dependencies (100% offline self-contained).

---

## Remediation Plans, Counterfactual Simulation & Simulator HTML

### Minimum Patch Sets (`remediation-json` & `remediation-md`)

`Remediation@1.0` groups active findings using a greedy weighted set-cover optimizer into ranked minimum-patch-set actions (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`):

```bash
vpp export --db workspace.vpp.db --format remediation-json --output out/remediation.json
vpp export --db workspace.vpp.db --format remediation-md --output out/remediation.md
```

- **`remediation-json` (`schema_version: "remediation.v1"`):** Contains `run_id`, `profile`, `summary` (`action_count`, `total_findings_covered`, `total_kev_covered`, `total_p1_covered`, `total_p2_covered`, `total_pre_kev_covered`, `total_operational_risk_reduced`, `max_cumulative_risk_share`), and `actions[]` (each with `action_id`, `rank`, `action_type`, `target_key`, `title`, `summary`, `finding_count`, `asset_count`, `kev_count`, `p1_count`, `p2_count`, `pre_kev_count`, `operational_risk_reduced`, `cumulative_risk_share`, `finding_ids`, and `primary_finding_ids`).
- **`remediation-md`:** Markdown summary table and per-action breakdown sorted by `rank`.

### Counterfactual Simulation (`vpp simulate --output-md | --output-json`)

`vpp simulate` evaluates what-if risk reduction without mutating `.vpp.db`:

```bash
vpp simulate --db workspace.vpp.db --goal clear-kev --output-md out/qbr_kev.md --output-json out/qbr_kev.json
```

- **`--output-md`:** Renders a QBR / pentest outbrief memo containing **Executive Delta** (`Active Findings`, `CISA KEV Findings`, `Priority P1/P2 Findings`, `Pre-KEV Breakout Signals`, `Total Operational Risk` before vs. after), **Selected Remediation Actions**, **SLA Bucket Shift**, **Priority Tier Shift**, **Top Asset Risk Reduction**, and the **Residual KEV & Pre-KEV Guardrail**.
- **`--output-json` / `--json`:** Emits `before`, `after`, `delta`, `risk_reduction_pct`, `selected_actions`, `goal_summary` (when `--goal` is used), `by_sla`, `by_priority`, `by_asset`, `unresolved_kevs`, and `unresolved_pre_kevs`.

### Offline Interactive Simulator HTML (`simulator-html`)

```bash
vpp export --db workspace.vpp.db --format simulator-html --output out/remediation_simulator.html
# Or alongside a CLI simulation run:
vpp simulate --db workspace.vpp.db --goal risk-pct --target-risk-pct 80 --output-html out/remediation_simulator.html
```

Generates a self-contained, zero-CDN HTML document embedding a sanitized JSON snapshot (`schema_version: "vpp.simulator.v1"` with `summary`, `actions[]`, `findings[]`, `assets[]`). Recipients can toggle remediation actions interactively in any offline browser to explore risk, KEV, P1, and SLA reductions. It is strictly a point-in-time read-only snapshot and never writes back to `.vpp.db`.

---

## Asset Inventory Audit (`vpp assets audit --output-md | --json`)

```bash
vpp assets audit --db workspace.vpp.db --assets assets.yaml --output-md out/assets_audit.md --json
```

- **JSON fields:** `run_id`, `total_assets`, `matched_assets`, `shadow_assets_count`, `coverage_pct`, `unknown_exposure_count`, `total_rules`, `stale_rules_count`, `stale_rules`, `stale_rule_ids`, `matched_rule_counts`, `shadow_assets`, `unknown_exposure_assets`, and `assets`.
- **`--output-md`:** Renders **Coverage Summary**, **Shadow Assets (Unmatched)**, **Unknown Exposure Assets** (`internet_facing: null`), and **Stale Rules (0 Matched Assets)**.

---

## PR Diff Comment & Closed-Loop Handoff Verification (`vpp diff`)

Compare two runs in `.vpp.db` (or two scan files on the fly), verify sealed `RemediationHandoff@1.0` contracts, and render a concise CI pull-request Markdown comment:

```bash
vpp diff --db workspace.vpp.db run_base run_head \
  --verify-handoff hof_v1_... \
  --fail-on stale-assumption \
  --output-pr-comment out/diff_pr_comment.md \
  --output-json out/diff_report.json
```

Surfaces delta counts (`newly_introduced_high_risk`, `threat_intel_escalated`, `verified_remediated` split into `patched` vs `asset_missing`, `invalidated_assumptions`, `shadow_assets_new`/`resolved`), verifies handoff contracts into one of five deterministic statuses (`VERIFIED_CLOSED`, `PARTIALLY_CLOSED`, `UNRESOLVED`, `UNVERIFIED_ASSET_MISSING`, `REGRESSED_OR_NEW_EXPOSURE`), checks BOD 26-04 3-day forensic triage readiness (`triage_runs`), and returns exit code `2` when `--fail-on` (`p1|p2|kev|pre-kev|stale-assumption|handoff-unverified|triage-unverified`) triggers.

---

## JSON Interpretation (`--output` / `vpp export --format json`)

DuckDB JSON exports (`schema_version: "2.0.0"`) stream asset-by-asset and finding-by-finding without loading the full run into RAM.

Under the default `namespace` overlay mode:

- **Finding base fields:** `finding_id`, `asset_id`, `scoring_track` (`cve_threat` | `exposure_weakness`), `primary_cve`, `cves`, `cwes`, `ghsa_ids`, `detection_mode`, `signal_reliability`, `ingestion_confidence`, `fidelity_tier`, `source_format`, `is_deduplicated`, `source_count`, `evidence`.
- **`enrichment`:** Effective `cvss_score`, `cvss_vector`, `cvss_version`, `cvss_provenance` (`NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing`), `epss_score`, `epss_percentile`, `epss_model_version`, `epss_date`, `in_kev` (union across primary and secondary CVEs), `kev_date_added`, `kev_due_date`, `kev_ransomware`, `in_vulncheck_kev`, `vulncheck_ransomware`, `euvd_id`, `euvd_exploited`, `euvd_score`, `verified_exploit`, `heuristic_exploit_mention`, `exploit_refs`, `sources`.
- **`derived["Scoring@3.0"]`:** `raw_risk_score`, `operational_score`, `risk_band`, and `score_trace` (per-component `breakdown`, `aci_capabilities`, `aci_chains`, secondary-KEV metadata, `extended_intel_bonus` / `extended_intel_reasons`, and `score_trace["ml_aci"]` containing `ml_mode`, `enabled`, `model_id`, `ml_confidence`, `ml_capabilities`, `ml_attributions`, `applied_uplift`, `max_aci_uplift`, `negated_guarded`, and optional `model_sha256`; when `ml.mode: active` applies uplift, `breakdown["ml_aci_uplift"]` records the exact delta).
- **`derived["Triage@2.0"]`:** `profile`, `priority_tier`, `oal_compat`, `ssvc_action`, `sla_bucket`, `sla_days`, `decision_status` (`active`, `deferred_*`, `accepted_*`, `mitigated`, `vex_not_affected`), `decision_id`, `assumed_state`, `rationale_summary`, plus VEX fields (`vex_status`, `vex_statement_id`, `vex_rationale`).
- **`derived["ACI@2.0"]`:** `capabilities`, `chains`, `matched_tokens`, `confidence`, `uplift_score`.
- **Pre-KEV & EPSS Velocity Fields (in `enrichment_snapshots`, `vpp_explain_finding`, `vpp gui`, and `vpp ui`):** `epss_delta_7d`, `epss_delta_30d`, `epss_slope`, `pre_kev_score`, `pre_kev_flag` (boolean breakout indicator), and `pre_kev_reasons` (`pre_kev_reasons_json` in DuckDB).

Use `--presentation --overlay-mode flatten` on `vpp scan` (or `--overlay-mode flatten` on `vpp export --format json`) to flatten derived fields directly onto each finding object. See [Presentation Overlays](Presentation%20Overlays.md).

---

## CSV Interpretation

CSV export supports three profiles (`--csv-profile full|analyst|audit`):

1. **`analyst` (40 columns):** Compact triage & SLA queue fields (`run_id`, `asset_*`, `inventory_status`, `owner`, `internet_facing`, `asset_criticality`, `finding_id`, `title`, `severity`, `scoring_track`, `detection_mode`, `signal_reliability`, `ingestion_confidence`, `fidelity_tier`, `source_format`, `primary_cve`, `cvss_score`, `cvss_version`, `cvss_provenance`, `epss_score`, `epss_percentile`, `cisa_kev`, `verified_exploit`, `raw_score`, `operational_score`, `risk_band`, `priority_tier`, `oal_compat`, `ssvc_action`, `sla_bucket`, `sla_days`, `decision_status`, `affected_port`, `protocol`, `is_deduplicated`, `source_count`).
2. **`full` (60 columns, default):** All `analyst` columns plus `canonical_key`, `cves`, `cwes`, `ghsa_ids`, `cvss_vector`, `kev_date_added`, `kev_due_date`, `kev_ransomware`, `heuristic_exploit_mention`, `package_purl`, `location_uri`, `line_number`, `service_name`, `open_ports`, `aci_capabilities`, `aci_chains`, `aci_confidence`, `aci_uplift_score`, `description`, `solution`.
3. **`audit` (68 columns):** All `full` columns plus `matched_rule_id`, `decision_id`, `rationale_summary`, `epss_model_version`, `epss_date`, `enrichment_sources`, `score_trace_json`, `assumed_state_json`.

Example commands:

```bash
# Fast analyst triage sheet from DuckDB workspace
vpp export --db workspace.vpp.db --format csv --csv-profile analyst -o triage.csv

# Full audit traceability sheet during scan
vpp scan scan.nessus --profile bod-26-04 --output-csv audit.csv --csv-profile audit
```

**CSV Formula-Injection Protection:** Enabled by default (prefixes dangerous leading `=`, `+`, `-`, `@`, `\t`, `\r` cells). Disabling sanitization requires **both** `--no-csv-sanitize` and explicit `--confirm-unsafe-csv` (refusal exits with code `2`).

---

## RunManifest & Verification

Verify a generated RunManifest and all listed output artifacts without touching caches or writing files:

```bash
vpp verify out/prod_scan_runmanifest.json
```

See [RunManifest Overview](RunManifest.md) and [RunManifest Technical Deep Dive](RunManifest_Technical.md).

---

## Signed Webhook Output Interpretation

When configured in `config.yaml` (`webhook.enabled: true`) or overridden via `--webhook-endpoint <HTTPS_URL>` and `--webhook-oal-filter <all|P1|P1b|P2>`, VulnParse-Pin emits a signed JSON notification:

- **Headers:** `X-VPP-Signature` (HMAC-SHA256 using `VP_WEBHOOK_HMAC_KEY`), `X-VPP-Timestamp`, `X-VPP-Nonce`, `X-VPP-Key-Id`, `X-VPP-Event`.
- **Ledger reason codes:** `WEBHOOK_EMIT_STARTED`, `WEBHOOK_EMIT_SUCCEEDED`, `WEBHOOK_EMIT_FAILED`, `WEBHOOK_EMIT_SKIPPED_DISABLED`, `WEBHOOK_EMIT_SKIPPED_POLICY`, `WEBHOOK_EMIT_SPOOLED_FOR_RETRY`.
- **Spool fallback:** Failed deliveries (when `webhook.allow_spool: true`) are written to `<output_dir>/webhook_spool/webhook_<timestamp>_<nonce>.json` (default `spool_subdir: webhook_spool`).

---

## Interactive Workbenches (`vpp gui` & `vpp ui`)

For browser-based exploration with zero optional dependencies (core install), launch the 8-tab local workbench (`Overview`, `What-If Simulator`, `Findings & Trace`, `Assets & Shadow IT`, `Deferrals & Waivers`, `Diff & Drift`, `Exports & Proof`, `Forensic Triage`):

```bash
vpp gui --db workspace.vpp.db --assets assets.yaml --decisions decisions.yaml
```

For terminal-based exploration of `.vpp.db` at scale (paged SQL queries in `< 1.0s` even at 500k–700k findings; requires `[ui]` extra), run:

```bash
vpp ui --db workspace.vpp.db --decisions decisions.yaml --output-dir out/
```

Inside `vpp ui`, press `a` to view `Remediation@1.0` actions, `b` to filter Pre-KEV breakout signals, `e` to export a single-finding Decision Defense Dossier, or `E` to export a full-run dossier bundle.

## Related Docs

- [Presentation Overlays](Presentation%20Overlays.md)
- [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)
- [RunManifest Overview](RunManifest.md)
- [RunManifest Technical Deep Dive](RunManifest_Technical.md)
- [ScanResult & DuckDB Schema](ScanResult_Schema.md)
- [Usage](Usage.md)
