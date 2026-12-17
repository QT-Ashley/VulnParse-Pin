# ScanResult, DuckDB, and Context Schemas

VulnParse-Pin **v2.2.0** (`Apache-2.0`) persists every scan run in a **17-table DuckDB workspace (`.vpp.db`)** and validates JSON exports, asset inventories, triage decisions, remediation handoffs, BOD 26-04 triage playbooks/evidence manifests, and manifests with **JSON Schema Draft 2020-12** contracts under `src/vulnparse_pin/core/schemas/`.

> [!NOTE]
> This page documents `vpp`'s **output** `ScanResult` JSON schema, DuckDB workspace tables, and context/handoff contracts (`assets.yaml`/`assets.d/`, `decisions.yaml`/`decisions.d/`, `RemediationHandoff@1.0`). For supported **input** scanner formats, XML tags, OCSF events, VEX inputs, and CSV columns accepted by `vpp scan`, see [Input Scan Schemas](Input_Scan_Schemas.md).

---

## 1. DuckDB Workspace Schema (`.vpp.db` — 17 Tables)

Defined in `src/vulnparse_pin/storage/schema.sql` and managed by `VppDatabase` (`src/vulnparse_pin/storage/db.py`) and `src/vulnparse_pin/storage/repositories.py` (with automatic idempotent `ensure_v21_schema()` migration for existing `v2.0.x` / `v2.1.x` workspaces):

| Table | Primary Key | Purpose |
| --- | --- | --- |
| `runs` | `run_id` | Run metadata (`created_at_utc`, `vpp_version`, `profile`, `config_sha256`, `assets_sha256`, `decisions_sha256`, `intel_metadata_json`, `manifest_digest`, `input_files_json`, `baseline_run_id`, `vex_sha256`) |
| `assets` | `(run_id, asset_id)` | Canonicalized assets (`canonical_key`, `hostname`, `ip_address`, `target_uri`, `image_or_repo`, `os`, `declared_criticality`, `derived_criticality`, `internet_facing`, `owner`, `env_tags_json`, `inventory_status` [`matched` \| `unmatched_shadow`], `matched_rule_id`, `open_ports_json`) |
| `asset_aliases` | — | Resolved identity aliases (`run_id`, `asset_id`, `alias_type`, `alias_value`) including normalized cloud resource IDs |
| `findings` | `(run_id, finding_id)` | Deduplicated canonical findings (`scoring_track` [`cve_threat` \| `exposure_weakness`], `primary_cve`, `cves_json`, `cwes_json`, `ghsa_ids_json`, `title`, `description`, `solution`, `plugin_output`, `affected_port`, `protocol`, `service_name`, `location_uri`, `line_number`, `package_purl`, `scanner_severity`, `scanner_cvss_score`, `scanner_cvss_vector`, `detection_mode`, `signal_reliability`, `ingestion_confidence`, `fidelity_tier`, `source_format`, `references_json`, `tags_json`, `exploit_evidence`, `is_deduplicated`, `source_count`) |
| `finding_evidence` | — | Per-detection cross-scanner provenance (`run_id`, `finding_id`, `evidence_idx`, `source_format`, `scanner_sig`, `raw_severity`, `raw_cvss`, `raw_location`, `evidence_excerpt`) |
| `finding_cves` | `(run_id, finding_id, cve_id)` | Normalized many-to-many CVE links per finding |
| `enrichment_snapshots` | `(run_id, cve_id)` | Run-pinned CVE intel (`cvss_score`, `cvss_vector`, `cvss_version`, `cvss_provenance`, `epss_score`, `epss_percentile`, `epss_model_version`, `epss_date`, `in_kev`, `kev_date_added`, `kev_due_date`, `kev_ransomware`, `kev_required_action`, `verified_exploit`, `heuristic_exploit_mention`, `exploit_refs_json`, `ghsa_ids_json`, `osv_ids_json`, `enrichment_confidence`, `sources_json`, `epss_delta_7d`, `epss_delta_30d`, `epss_slope`, `pre_kev_score`, `pre_kev_flag`, `pre_kev_reasons_json`, plus v2.2.0 extended-intel columns `in_vulncheck_kev`, `vulncheck_ransomware`, `euvd_id`, `euvd_exploited`, `euvd_score`) |
| `aci_signals` | `(run_id, finding_id)` | `ACI@2.0`/`ACI@3.0` inference (`asset_id`, `capabilities_json`, `chains_json`, `matched_tokens_json`, `confidence`, `uplift_score`, `ml_capabilities_json`, `ml_attributions_json`, `ml_confidence`, `ml_model_id`) |
| `scores` | `(run_id, finding_id)` | `Scoring@3.0` dual-track scores (`asset_id`, `scoring_track`, `raw_risk_score`, `operational_score`, `risk_band`, `score_trace_json`) |
| `triage_decisions` | `(run_id, finding_id)` | `Triage@2.0` outputs (`asset_id`, `profile`, `priority_tier`, `oal_compat`, `ssvc_action`, `sla_bucket`, `sla_days`, `decision_status` [`active`, `deferred_*`, `accepted_*`, `mitigated`, `vex_not_affected`], `decision_id`, `assumed_state_json`, `rationale_summary`, plus v2.2.0 VEX columns `vex_status`, `vex_statement_id`, `vex_rationale`) |
| `diff_events` | — | Persisted `DiffEngine` events (`diff_id`, `base_run_id`, `target_run_id`, `category`, `finding_id`, `asset_id`, `cve_id`, `details_json`) |
| `ledger_events` | `(run_id, seq)` | Append-only SHA-256 hash-chained events (`ts`, `component`, `event_type`, `subject_ref`, `why`, `evidence_digest`, `prev_hash`, `entry_hash`) |
| `remediation_actions` | `(run_id, action_id)` | `Remediation@1.0` minimum-patch-set actions (`rank`, `action_type`, `target_key`, `title`, `summary`, `finding_count`, `asset_count`, `kev_count`, `p1_count`, `p2_count`, `pre_kev_count`, `operational_risk_reduced`, `cumulative_risk_share`, `metadata_json`) |
| `remediation_action_findings` | `(run_id, action_id, finding_id)` | Many-to-many links between remediation actions and covered active findings (`is_primary_action`) |
| `remediation_handoffs` | `(run_id, handoff_id)` | Sealed `RemediationHandoff@1.0` contracts (`created_at_utc`, `schema_version`, `selector_json`, `action_ids_json`, `target_finding_ids_json`, `target_asset_ids_json`, `projected_findings_closed`, `projected_risk_reduced`, `payload_sha256`, `handoff_json`, `bundle_path`, `metadata_json`) |
| `vex_statements` | `(run_id, statement_id)` | Validated OpenVEX v0.2.0 / CycloneDX 1.5/1.6 VEX statements (`source_format`, `document_id`, `document_sha256`, `source_file`, `vuln_id`, `status`, `justification`, `impact_statement`, `action_statement`, `timestamp`, `product_purls_json`, `product_refs_json`, `asset_selectors_json`, `author`, `valid_for_suppression`, `validation_note`, `requires_subcomponent_purl`) |
| `triage_runs` | `(run_id, triage_id)` | BOD 26-04 3-day forensic triage runs (`triage_id`, `run_id`, `handoff_id`, `created_at_utc`, `updated_at_utc`, `schema_version`, `status`, `verdict`, `selector_json`, `target_asset_ids_json`, `target_finding_ids_json`, `playbook_ids_json`, `routing_trace_json`, `plan_sha256`, `manifest_sha256`, `plan_json`, `manifest_json`, `bundle_path`, `ioc_hit_count`, `metadata_json`) |

---

## 2. Normalized DuckDB JSON Export (`schema_version: "2.0.0"`)

Produced by `export_duckdb_json()` (`src/vulnparse_pin/utils/reportgen.py`) via `vpp scan -o ...` or `vpp export --format json`:

```json
{
  "schema_version": "2.0.0",
  "run_id": "run_20261124T...",
  "generated_at_utc": "2026-11-24T...",
  "profile": "bod-26-04",
  "presentation": {
    "overlay_mode": "namespace",
    "operational_scale": "0-10",
    "streaming": true
  },
  "run": { "...": "runs table metadata" },
  "assets": [
    {
      "asset_id": "aid_v2_...",
      "canonical_key": "...",
      "hostname": "edge-gw-01.corp.local",
      "ip_address": "203.0.113.10",
      "internet_facing": true,
      "inventory_status": "matched",
      "derived": {
        "Scoring@3.0": { "asset_criticality": "Extreme" }
      },
      "findings": [
        {
          "finding_id": "fid_v2_...",
          "scoring_track": "cve_threat",
          "primary_cve": "CVE-2024-3094",
          "cves": ["CVE-2024-3094"],
          "detection_mode": "credentialed_host",
          "signal_reliability": 1.0,
          "enrichment": {
            "cvss_score": 10.0,
            "cvss_version": "3.1",
            "cvss_provenance": "NVD",
            "epss_score": 0.91,
            "epss_percentile": 0.99,
            "in_kev": true
          },
          "derived": {
            "Scoring@3.0": { "raw_risk_score": 16.0, "operational_score": 10.0, "risk_band": "Critical", "score_trace": {} },
            "Triage@2.0": { "profile": "bod-26-04", "priority_tier": "P1", "oal_compat": "OAL-1", "ssvc_action": "Act", "sla_bucket": "3-day + Forensic Triage", "sla_days": 3, "decision_status": "active" },
            "ACI@2.0": { "capabilities": ["remote_execution"], "chains": [], "matched_tokens": [], "confidence": 0.85, "uplift_score": 1.25 }
          }
        }
      ]
    }
  ]
}
```

See [Presentation Overlays](Presentation%20Overlays.md) for `namespace` vs `flatten` field layout.

---

## 3. `scanResult.schema.json` (In-Memory `ScanResult` Contract)

Location: `src/vulnparse_pin/core/schemas/scanResult.schema.json` (JSON Schema Draft 2020-12).

Top-level required properties:

- `scan_metadata` (`source`, `scan_date`, `asset_count`, `vulnerability_count`, optional `parsed_at`, `source_file`, `scan_name`)
- `assets` (array of `Asset` objects with `findings`)
- `derived` (`DerivedContext` holding pass outputs)

In v2.0, `scanResult.schema.json` `$defs.Finding` includes v2 metadata fields (`cwes`, `ghsa_ids`, `service_name`, `location_uri`, `line_number`, `package_purl`, `detection_mode`, `tags`, `scoring_track`, `primary_cve`, `signal_reliability`, `epss_percentile`, `cvss_provenance`, `cvss_version`, `triage_profile`, `ssvc_action`, `sla_bucket`, `sla_days`, `decision_status`, `decision_id`), `source_format`, `fidelity_tier` (`full|partial|minimal|high|medium|low`), `ingestion_confidence`, and expanded `cve_analysis` properties (`cvss_provenance`, `cvss_version`, `epss_percentile`, `epss_model_version`, `epss_date`, `kev_*`, `verified_exploit`, `heuristic_exploit_mention`, `ghsa_ids`, `osv_ids`).

Validate a `ScanResult` object in Python:

```python
from vulnparse_pin.utils.schema_validate import validate_scan_result_schema

validate_scan_result_schema(my_scan_result)
```

---

## 4. `assets.schema.json` (`assets.yaml`)

Location: `src/vulnparse_pin/core/schemas/assets.schema.json` (Draft 2020-12, `additionalProperties: false`).

Defines pattern-based inventory context rules (`--assets assets.yaml`) used by `AssetContextMatcher` (`src/vulnparse_pin/core/assets_context.py`):

- **`version`**: `"v1"` or `"v2"`
- **`defaults`**: optional `criticality` (`critical|high|medium|low|null`), `internet_facing` (`boolean|null`), `owner`, `env` (string, string list, or `null`), `tags` (`{key: string}`)
- **`rules[]`** (`AssetRule`, `required: ["id"]`):
  - Identity / matchers: `id` (`minLength: 1`, `maxLength: 128`, non-whitespace `pattern: "\\S"`), `asset_id` (`string|null`, non-whitespace `pattern: "\\S"`), `aliases[]`, `cidrs[]`, `hostnames[]`, `uris[]`, `images[]`, `repos[]`
  - Context attributes: `internet_facing` (`boolean|null`), `criticality` (`critical|high|medium|low|null`), `owner`, `env`, `tags`
  - Matching precedence: `alias`/`asset_id` → exact IP/FQDN/URI/image → longest-prefix CIDR → most-specific `fnmatchcase` glob → `unmatched_shadow`
- **`decisions[]`** *(optional inline `InlineDecisionEntry` list)*: same fields as `decisions.schema.json`, including non-whitespace `pattern: "\\S"` validation on `id`, `cve_or_rule_id`, and `rationale` (plus `status` enum `["deferred", "accepted", "mitigated"]`)

---

## 5. `decisions.schema.json` (`decisions.yaml`)

Location: `src/vulnparse_pin/core/schemas/decisions.schema.json` (Draft 2020-12, `additionalProperties: false`).

Defines explicit risk-acceptance, deferral, and mitigation records (`--decisions decisions.yaml` or `vpp defer`):

- **`version`**: `"v1"` or `"v2"`
- **`decisions[]`** (`DecisionEntry`, `required: ["id", "cve_or_rule_id", "status", "rationale"]`):
  - `id` (1–128 chars), `asset_id` (optional), `asset_pattern` (optional glob/ID), `cve_or_rule_id` (CVE ID or scanner rule/template ID)
  - `status`: `"deferred"` | `"accepted"` | `"mitigated"`
  - `rationale`, `owner`, `created_at`, `expires_at`
  - **`assumptions`** *(optional object, `additionalProperties: false`)*:
    - `in_kev` (`boolean|null`)
    - `max_epss` (`0.0–1.0`)
    - `max_epss_percentile` (`0.0–1.0`)
    - `internet_facing` (`boolean|null`)
    - `max_cvss` (`0.0–10.0`)
  - **`forensic_evidence`** *(optional object, `additionalProperties: false`)*:
    - `triage_id` (`^trg_v1_[0-9a-f]{16}$`, required)
    - `manifest_sha256` (`(?:sha256:)?[0-9a-fA-F]{64}`, required)
    - `verdict` (`CLEAN_NO_IOC_DETECTED` | `SUSPICIOUS_ESCALATE_IR` | `INCONCLUSIVE_MISSING_ARTIFACTS`, required)
    - `verified_at_utc` (optional ISO-8601 UTC timestamp)
    - `bundle_ref` (optional path/archive reference)

During `TriageDecisionPass` (`Triage@2.0`), violated assumptions flip `deferred` to `deferred_invalidated` and `accepted` to `accepted_invalidated` (while `mitigated` remains `"mitigated"`). Under `--profile bod-26-04`, any `deferred`, `accepted`, or `mitigated` waiver on a `3-day + Forensic Triage` finding additionally enforces a DB-backed `forensic_evidence` gate against `triage_runs` for the active `run_id`, invalidating the waiver on `forensic_triage_missing`, `forensic_triage_unregistered`, `forensic_triage_not_clean` (must be `CLEAN_NO_IOC_DETECTED`), `forensic_triage_digest_mismatch`, or `forensic_triage_scope_mismatch`. During stored-assumption re-evaluation in `vpp diff`, any violated assumption (including `mitigated`) emits `<status>_invalidated` (`deferred_invalidated`, `accepted_invalidated`, `mitigated_invalidated`) and triggers `DiffEngine` (`--fail-on stale-assumption`).

## 6. `remediation_handoff.schema.json` (`RemediationHandoff@1.0`)

Location: `src/vulnparse_pin/core/schemas/remediation_handoff.schema.json` (Draft 2020-12).

Validates cryptographically sealed handoff payloads (`handoff_id: "hof_v1_<16-hex>"`, `schema_version: "RemediationHandoff@1.0"`) generated by `vpp export --format handoff-json|agent-pr-bundle`, `vpp_create_handoff`, and the `vpp gui` Handoff Builder, capturing `selector`, `actions[]`, `target_finding_ids[]`, `target_asset_ids[]`, `projected_impact`, `verification_contract`, and `integrity` (`payload_sha256` and optional HMAC-SHA256 signature).

## 7. `triage_playbook.schema.json` & `triage_evidence_manifest.schema.json` (`TriagePlaybook@1.0` / `TriageEvidenceManifest@1.0`)

Locations: `src/vulnparse_pin/core/schemas/triage_playbook.schema.json` and `src/vulnparse_pin/core/schemas/triage_evidence_manifest.schema.json` (Draft 2020-12).

- **`triage_playbook.schema.json` (`TriagePlaybook@1.0`):** Validates the `7` shipped CISA 6-step BOD 26-04 YAML playbooks (`src/vulnparse_pin/resources/playbooks/*.yaml`) and custom `--playbook-dir` definitions (`execution_mode`, `target_platform`, `archetype_id`, `match_criteria`, and `step_1_scoping` through `step_6_escalation_decision`).
- **`triage_evidence_manifest.schema.json` (`TriageEvidenceManifest@1.0`):** Validates sealed forensic evidence manifests (`triage_id: "trg_v1_<16-hex>"`, `run_id`, `handoff_id`, `scope`, `collection_provenance`, `artifacts[]`, `analysis`, `integrity` with `payload_sha256` and optional HMAC-SHA256 signature).

## Related Docs

- [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md)
- [Identity Contract](Identity%20Contract.md)
- [Output Interpretation](Output%20Interpretation.md)
- [Presentation Overlays](Presentation%20Overlays.md)
- [RunManifest Technical Deep Dive](RunManifest_Technical.md)
