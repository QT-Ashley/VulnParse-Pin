---
name: vpp-triage
description: >-
  Investigate VulnParse-Pin scan workspaces, Pre-KEV emerging threat signals,
  unmatched shadow assets, ACI@3.0 ML attributions, and Remediation@1.0
  counterfactual risk reduction via the vpp-mcp tools and Workbench UI.
---

# VulnParse-Pin Triage Workflow

Use the `vpp-mcp` tools in sequence to produce evidence-backed, audit-defensible triage decisions:

1. **Inspect Run Overview (`vpp_run_overview`)**:
   - Call `vpp_run_overview` (with `{}` for the latest populated run or an explicit `run_id`) to load KPI counts, priority lane distribution (`P1`, `P1B`, `P2`, `P3`, `P4`), KEV/Pre-KEV counts, unmatched shadow assets, and top `Remediation@1.0` actions.
2. **Focus on High-Risk, Pre-KEV, and Shadow Exposure (`vpp_query_findings`)**:
   - Filter by `priority="P1"` or `in_kev=true` for immediate KEV/active-exploitation exposure.
   - Filter by `pre_kev=true` to spot CVEs with rapid EPSS velocity or exploit momentum prior to CISA KEV listing.
   - Filter by `unmatched_shadow=true` to identify unmanaged assets missing from `assets.yaml`.
3. **Explain Scoring & ML Attributions (`vpp_explain_finding`)**:
   - Call `vpp_explain_finding(finding_id=..., run_id=...)` to inspect the full `score_trace` (including `ml_aci` and `pre_kev` components), SSVC decision path, merged scanner evidence, and linked remediation actions.
4. **Plan & Simulate Minimum-Patch Remediation (`vpp_remediation_plan`, `vpp_simulate_remediation`)**:
   - Retrieve ranked `Remediation@1.0` actions with `vpp_remediation_plan`.
   - Test candidate patch bundles read-only via `vpp_simulate_remediation(action_ids=[...])` before committing engineering cycles.
5. **Audit Drift & Manifest Integrity (`vpp_diff_and_drift`, `vpp_verify_manifest`)**:
   - Run `vpp_diff_and_drift` to detect newly introduced high-risk findings, threat-intel escalations, or invalidated deferral assumptions.
   - Run `vpp_verify_manifest` to verify RunManifest cryptographic digests and hash-chained ledger integrity.
6. **Propose Deferrals Only With Falsifiable Assumptions (`vpp_propose_deferral`, requires `--allow-write`)**:
   - Never propose a deferral without `owner`, a future ISO-8601 `expires_at`, and non-empty falsifiable `assumptions` (e.g. `{"in_kev": false, "max_epss": 0.1}`). Every proposal appends an `MCP_DEFERRAL_PROPOSED` entry to the DuckDB hash-chained ledger.
