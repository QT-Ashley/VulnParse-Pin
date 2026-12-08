# VulnParse-Pin MCP Plugin (`vpp-mcp`)

[![vpp-mcp MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin/badges/score.svg)](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin)

Local-first MCP server and interactive browser workbench (`ui://vpp/workbench.html`) for VulnParse-Pin v2.1.1. Connect AI assistants or IDE agents directly to your local `.vpp.db` workspace without exposing raw SQL or sending scan data to external services.

## Security Model

- **Read-only by default**: Opens `.vpp.db` with `read_only=True` and exposes 7 inspection, explanation, simulation, diff, and RunManifest verification tools.
- **Write tools are opt-in**: Pass `--allow-write` to unlock 3 mutating tools (`vpp_scan_and_diff`, `vpp_propose_deferral`, and `vpp_export_dossier`). Deferrals require an `owner`, a future `expires_at`, and non-empty falsifiable `assumptions`, and record a tamper-evident `MCP_DEFERRAL_PROPOSED` entry in `ledger_events`.
- **Workspace confinement**: Use `--assets` and `--decisions` to bind policy files, and pass `--workspace-root` to confine RPC file reads and writes strictly to `[workspace_root]` (`enforce_root_read=True` by default whenever `--workspace-root` is set) with `PermFileHandler` symlink and directory checks.
- **Zero stdout pollution on `stdio`**: All banners, logs, and diagnostics go to `stderr` so JSON-RPC frames on `stdout` stay clean.
- **Fail-closed `streamable-http`**: Binds `127.0.0.1:8765` by default; non-loopback `--host` values refuse startup unless `--auth-token-env` points to a secret of at least 16 characters. Enforces `Host` and `Origin` checks, `application/json` content types, duplicate-header and `Transfer-Encoding` rejection, Bearer `Authorization` (`hmac.compare_digest`), concurrency/depth/batch caps, and a `4 MiB` request limit.

## Quick Start

```bash
# Default read-only stdio transport
vpp mcp --db .vpp.db

# Streamable HTTP on loopback
vpp mcp --db .vpp.db --transport streamable-http --host 127.0.0.1 --port 8765

# Enable opt-in write tools with explicit assets/decisions and workspace confinement
vpp mcp --db .vpp.db --allow-write --assets assets.yaml --decisions decisions.yaml --workspace-root .
```

## Available Tools (7 Read-Only + 3 Opt-In Write)

- **Read-only (always enabled):**
  - `vpp_run_overview` — Run KPIs, priority lane counts (`P1`, `P1B`, `P2`, `P3`, `P4`), KEV/Pre-KEV totals, unmatched shadow assets, and top `Remediation@1.0` actions.
  - `vpp_query_findings` — Paged findings search supporting single or comma-separated multi-tier `priority` values (for example, `"P1,P1B"`), `decision_status` (`active`, `waived`, `invalidated`, `non_active`, or specific statuses), `track`, `in_kev`, `pre_kev`, `unmatched_shadow`, `search`, `limit`, and `offset` filters.
  - `vpp_explain_finding` — Full `score_trace` (including `ACI@3.0` ML attributions and Pre-KEV momentum), SSVC decision path, merged scanner evidence, and linked remediation actions.
  - `vpp_remediation_plan` — Ranked minimum-patch `Remediation@1.0` actions (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`).
  - `vpp_simulate_remediation` — Read-only what-if risk-reduction simulator supporting `action_ids`, `run_id`, `top_n`, `action_types`, `target_filter`, `goal` (`clear-kev`, `clear-p1`, `clear-3day`, `clear-pre-kev`, `risk-pct`), and `target_risk_pct`. Returns SLA/priority/asset breakdowns, unresolved KEV/Pre-KEV guardrails, and a burn-down curve.
  - `vpp_diff_and_drift` — Compare runs and evaluate `pre-kev` or `stale-assumption` drift (with optional read-only `re_enrich`).
  - `vpp_verify_manifest` — Verify `RunManifest` digests, ledger hash chains, and output file hashes.
- **Write-gated (require `--allow-write`):**
  - `vpp_scan_and_diff` — Run offline scan ingestion and optional baseline diff inside the confined workspace.
  - `vpp_propose_deferral` — Record a `deferred`, `accepted`, or `mitigated` entry in `decisions.yaml` and refresh DuckDB triage/remediation state.
  - `vpp_export_dossier` — Export one of 8 confined workspace artifacts: `dossier-md`, `dossier-html`, `roadmap-md`, `roadmap-html`, `remediation-json`, `remediation-md`, `csv`, or `json`. (To export a standalone offline `simulator-html` file, use the CLI `vpp export --format simulator-html` or download it directly from `vpp gui`.)

## Interactive 7-Tab Workbench (`ui://vpp/workbench.html`)

VulnParse-Pin ships a zero-CDN, self-contained 7-tab HTML workbench shared across three modes: **MCP App (`mcp`)** inside compatible AI hosts, **local browser GUI (`vpp gui`)**, and **offline `simulator-html` exports**:

1. **Overview** — Run KPIs (including clickable Active Waivers and Invalidated Waivers), SLA distribution bars, risk burn-down preview, and Pre-KEV emerging threat alerts.
2. **What-If Simulator** — Interactive `Remediation@1.0` action selection, preset goals (`Top 3`, `Clear KEVs`, `Clear 3-Day`, `80% Risk Cut`), and burn-down charts.
3. **Findings & Trace** — Filterable, paginated queue (`Prev`/`Next` controls showing `100` findings per page) with quick chips (`Active Only`, `Deferred / Waived`, `Invalidated`, `P1` matching both `P1` and `P1B`, `KEV`, `Pre-KEV`, `Shadow IT`, `Track A`/`B`), inline governance tags (`DEFERRED`, `ACCEPTED`, `MITIGATED`, `INVALIDATED WAIVER`), full `score_trace` inspector, and write-gated deferral form (in `vpp gui --allow-write`).
4. **Assets & Shadow IT** — Inventory coverage, unmatched shadow hosts, stale `assets.yaml` rules, and write-gated rule promotion (in `vpp gui --allow-write`).
5. **Deferrals & Waivers** — Dedicated list of all deferred, risk-accepted, mitigated, and invalidated findings in the run plus the configured `decisions.yaml` and inline `assets.yaml` governance rules with live match counts.
6. **Diff & Drift** — Scan-over-scan comparisons and invalidated waiver/assumption tracking.
7. **Exports & Proof** — Client-side in-memory exports (including `simulator-html` in `vpp gui`) and `RunManifest` cryptographic verification.

```bash
# Export a standalone, client-shareable offline simulator HTML (zero network calls)
vpp export --db .vpp.db --format simulator-html -o simulator.html

# Or launch the interactive browser workbench locally (read-only by default)
vpp gui --db .vpp.db
```
