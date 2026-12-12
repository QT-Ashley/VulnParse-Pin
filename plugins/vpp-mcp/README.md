# VulnParse-Pin MCP Plugin (`vpp-mcp`)

[![vpp-mcp MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin/badges/score.svg)](https://glama.ai/mcp/servers/QT-Ashley/VulnParse-Pin)

Local-first MCP server and interactive browser workbench (`ui://vpp/workbench.html`) for VulnParse-Pin v2.2.0. Connect AI assistants or IDE agents directly to your local `.vpp.db` workspace without exposing raw SQL or sending scan data to external services.

## Security Model

- **Read-only by default**: Opens `.vpp.db` with `read_only=True` and exposes 7 inspection, explanation, simulation, diff, and RunManifest verification tools.
- **Scoped opt-in write tools**: Pass `--allow-write` to unlock up to 4 mutating tools (`vpp_scan_and_diff`, `vpp_propose_deferral`, `vpp_export_dossier`, and `vpp_create_handoff`), and restrict capabilities further with `--mcp-scopes` (`read`, `export`, `handoff`, `defer`, `scan`; write scopes strictly require `--allow-write`).
- **Prompt-injection framing**: Scanner-derived titles, descriptions, remediation strings, and VEX prose returned by MCP tools and `RemediationHandoff@1.0` payloads are sanitized (ANSI, control, and bidirectional override stripping plus Markdown fence escaping) and tagged (`untrusted_scanner_fields_sanitized`).
- **Workspace confinement**: Use `--assets` and `--decisions` (single YAML file or `assets.d/` / `decisions.d/` overlay directories) to bind policy files, and pass `--workspace-root` to confine RPC file reads and writes strictly to `[workspace_root]` (`enforce_root_read=True` by default whenever `--workspace-root` is set) with `PermFileHandler` symlink and directory checks.
- **Zero stdout pollution on `stdio`**: All banners, logs, and diagnostics go to `stderr` so JSON-RPC frames on `stdout` stay clean (bounded 8 KiB `\n`-terminated header framing and strict finite-JSON parsing).
- **Fail-closed `streamable-http`**: Binds `127.0.0.1:8765` by default; non-loopback `--host` values refuse startup unless `--auth-token-env` points to a secret of at least 16 characters, with optional explicit `--allowed-host` allowlisting while blocking wildcard `0.0.0.0`/`::` `Host` headers. Enforces `Host` and `Origin` checks, `application/json` content types, duplicate-header and `Transfer-Encoding` rejection, Bearer `Authorization` (`hmac.compare_digest`), concurrency/depth/batch caps, and a `4 MiB` request limit.

## Quick Start

```bash
# Default read-only stdio transport
vpp mcp --db .vpp.db

# Streamable HTTP on loopback
vpp mcp --db .vpp.db --transport streamable-http --host 127.0.0.1 --port 8765

# Enable only handoff and read scopes (least privilege for coding agents)
vpp mcp --db .vpp.db --allow-write --mcp-scopes read,handoff --workspace-root .

# Enable all opt-in write tools with GitOps overlay directories
vpp mcp --db .vpp.db --allow-write --assets assets.d/ --decisions decisions.d/ --workspace-root .
```

## Available Tools (7 Read-Only + 4 Opt-In Write)

- **Read-only (always enabled, `read` scope):**
  - `vpp_run_overview` — Run KPIs, priority lane counts (`P1`, `P1B`, `P2`, `P3`, `P4`), KEV/Pre-KEV totals, VEX statement/conflict counts, VulnCheck KEV++ / EUVD counts, unmatched shadow assets, and top `Remediation@1.0` actions.
  - `vpp_query_findings` — Paged findings search supporting single or comma-separated multi-tier `priority` values (for example, `"P1,P1B"`), `decision_status` (`active`, `waived`, `invalidated`, `non_active`, `vex_not_affected`, or specific statuses), `track`, `in_kev`, `pre_kev`, `unmatched_shadow`, `search`, `limit`, and `offset` filters, plus VEX and extended-intel columns.
  - `vpp_explain_finding` — Full `score_trace` (including `ACI@3.0` ML attributions and Pre-KEV momentum), SSVC decision path, VEX evaluation/conflict status, VulnCheck KEV++ / EUVD metadata, merged scanner evidence, and linked remediation actions.
  - `vpp_remediation_plan` — Ranked minimum-patch `Remediation@1.0` actions (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`).
  - `vpp_simulate_remediation` — Read-only what-if risk-reduction simulator supporting `action_ids`, `run_id`, `top_n`, `action_types`, `target_filter`, `goal` (`clear-kev`, `clear-p1`, `clear-3day`, `clear-pre-kev`, `risk-pct`), and `target_risk_pct`. Returns SLA/priority/asset breakdowns, unresolved KEV/Pre-KEV guardrails, and a burn-down curve.
  - `vpp_diff_and_drift` — Compare runs, evaluate `pre-kev` / `stale-assumption` / `handoff-unverified` drift (with optional read-only `re_enrich`), and verify `RemediationHandoff@1.0` contracts (`verify_handoffs`, `auto_verify_recorded_handoffs`, `hmac_env`).
  - `vpp_verify_manifest` — Verify `RunManifest` digests, ledger hash chains, and output file hashes.
- **Write-gated (require `--allow-write` and matching `--mcp-scopes`):**
  - `vpp_scan_and_diff` (`scan` scope) — Run offline scan ingestion and optional baseline diff inside the confined workspace.
  - `vpp_propose_deferral` (`defer` scope) — Record a `deferred`, `accepted`, or `mitigated` entry (with optional `expected_decisions_sha256` / `expected_sha256` OCC returning `409 Conflict` on mismatch), or pass `output_fragment` / `fragment_dir` for zero-DB-write GitOps PR fragment export.
  - `vpp_export_dossier` (`export` scope) — Export one of 9 confined workspace artifacts: `dossier-md`, `dossier-html`, `roadmap-md`, `roadmap-html`, `remediation-json`, `remediation-md`, `handoff-json`, `csv`, or `json`.
  - `vpp_create_handoff` (`handoff` scope) — Generate a cryptographically sealed `RemediationHandoff@1.0` contract (and optional `handoff.json` / `Agent-PR` bundle directory with `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS`), persisting into DuckDB with a hash-chained `REMEDIATION_HANDOFF_CREATED` ledger event unless `record_in_db=false`.

## Interactive 7-Tab Workbench (`ui://vpp/workbench.html`)

VulnParse-Pin ships a zero-CDN, self-contained 7-tab HTML workbench shared across three modes: **MCP App (`mcp`)** inside compatible AI hosts, **local browser GUI (`vpp gui`)**, and **offline `simulator-html` exports**:

1. **Overview** — Run KPIs (including clickable Active Waivers and Invalidated Waivers), SLA distribution bars, risk burn-down preview, and Pre-KEV emerging threat alerts.
2. **What-If Simulator** — Interactive `Remediation@1.0` action selection, preset goals (`Top 3`, `Clear KEVs`, `Clear 3-Day`, `80% Risk Cut`), burn-down charts, and **Handoff Builder** modal (`vpp gui`).
3. **Findings & Trace** — Filterable, paginated queue (`Prev`/`Next` controls showing `100` findings per page) with quick chips (`Active Only`, `Deferred / Waived`, `Invalidated`, `P1` matching both `P1` and `P1B`, `KEV`, `Pre-KEV`, `Shadow IT`, `Track A`/`B`), inline governance tags (`DEFERRED`, `ACCEPTED`, `MITIGATED`, `INVALIDATED WAIVER`), full `score_trace` inspector, read-only **Copy GitOps Fragment YAML** (`gui_render_decision_fragment`), and write-gated deferral form (in `vpp gui --allow-write`).
4. **Assets & Shadow IT** — Inventory coverage, unmatched shadow hosts, stale rules, and write-gated **Shadow-IT Quick-Tag** rule promotion (in `vpp gui --allow-write`, supporting `assets.d/` and OCC).
5. **Deferrals & Waivers** — Dedicated list of all deferred, risk-accepted, mitigated, and invalidated findings in the run plus the configured `decisions.yaml`/`decisions.d/` and inline `assets.yaml`/`assets.d/` governance rules with live match counts.
6. **Diff & Drift** — Scan-over-scan comparisons, invalidated waiver/assumption tracking, and closed-loop handoff verification status.
7. **Exports & Proof** — Client-side in-memory exports (including `simulator-html`, `handoff-json`, and `PR_BRIEF.md` in `vpp gui`) and `RunManifest` cryptographic verification.

```bash
# Export a standalone, client-shareable offline simulator HTML (zero network calls)
vpp export --db .vpp.db --format simulator-html -o simulator.html

# Or launch the interactive browser workbench locally (read-only by default)
vpp gui --db .vpp.db
```
