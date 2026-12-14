# ADR-0005: Closed-Loop Remediation Handoff (`RemediationHandoff@1.0`) & Zero-Server GitOps Seam

- Status: Accepted
- Date: 2026-12-10
- Deciders: Quashawn Ashley
- Tags: remediation|handoff|gitops|mcp|ui|security|schema|storage

## Context

VulnParse-Pin `v2.1.x` introduced `Remediation@1.0` minimum-patch grouping (`remediation_actions` / `remediation_action_findings`), read-only counterfactual simulation (`vpp simulate`), `vpp mcp` (`7` read-only + `3` write tools), and `vpp gui`. Two operational and governance gaps remained for engineering workflows and multi-team deployments:

1. **No verifiable engineering handoff contract:** Teams exporting ranked remediation actions had no cryptographically sealed payload specifying which exact `finding_id`s and `asset_id`s a patch was expected to close, no prompt-injection boundary sanitizing untrusted scanner text before consumption by AI coding agents, and no deterministic post-patch check in `vpp diff` to prove closure without regressions.
2. **Monolithic YAML merge bottlenecks & write races:** Single-file `assets.yaml` and `decisions.yaml` registries created Git merge conflicts across teams, lacked a zero-DB-write PR/MR fragment export path, and lacked optimistic concurrency controls (OCC) across CLI, MCP, and GUI mutations.

A closed-loop handoff contract and zero-server GitOps overlay seam are required so remediation and policy reviews stay fully offline, Git-native, tamper-evident, and fail-closed.

## Decision

Implement the **`RemediationHandoff@1.0`** closed-loop contract and **Zero-Server GitOps Overlay & OCC Seam** across `core/`, `storage/`, `cli/`, `mcp/`, and `ui/`:

1. **Signed `RemediationHandoff@1.0` Contract (`src/vulnparse_pin/core/handoff.py`, `src/vulnparse_pin/core/schemas/remediation_handoff.schema.json`)**:
   - Schema-validated (Draft 2020-12) contract built by `build_remediation_handoff()` from DuckDB `Remediation@1.0` actions using selectors `action_ids`, `goal` (`clear-kev`, `clear-p1`, `clear-3day`, `clear-pre-kev`, `risk-pct` with `target_risk_pct`), or `top_n` (default `3`).
   - Strips ANSI/VT100, control, and bidirectional override characters and escapes Markdown fences via `src/vulnparse_pin/utils/prompt_sanitization.py`, tagging payloads with `content_trust: "untrusted_scanner_fields_sanitized"` and recording exact counts in `sanitization_audit` (`stripped_ansi_sequences`, `stripped_bidi_or_format_chars`, `stripped_control_chars`, `escaped_fences`, `truncated_fields`, `flagged_injection_markers`).
   - Seals canonical JSON (`sort_keys=True`, `allow_nan=False`) with `payload_sha256`, deterministic `handoff_id` (`hof_v1_<16-hex>`), and optional `hmac-sha256` signature (`--handoff-hmac-env` / `VP_HANDOFF_HMAC_KEY`), persisted in the `remediation_handoffs` DuckDB table (schema table 15) alongside a hash-chained `REMEDIATION_HANDOFF_CREATED` ledger event.
   - `vpp export --format handoff-json|agent-pr-bundle` emits either `handoff.json` or a deterministic 4-file bundle (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, `SHA256SUMS`), with optional pinned-IP HTTPS webhook dispatch (`dispatch_handoff_webhook()`, blocked by `--offline`) and `--no-record-handoff` opt-out.
2. **Closed-Loop Post-Patch Verification (`src/vulnparse_pin/core/diff_engine.py`, `vpp diff --verify-handoff`)**:
   - `vpp diff --verify-handoff <handoff.json|hof_v1_...>` (with `--base`/`--target` aliases, `--handoff-hmac-env`, and `--fail-on handoff-unverified` returning exit code `2`) verifies payload integrity (`load_handoff_file` with `MAX_HANDOFF_BYTES = 32 MiB`, `O_NOFOLLOW`, `allow_nan=False`, constant-time digest/HMAC check) and evaluates `verification_contract.expected_closed_finding_ids` and `touched_asset_ids`.
   - Emits one of five deterministic statuses:
     - `VERIFIED_CLOSED`: All touched assets are present in the target run, all expected findings are absent or validly `mitigated`, and `0` new `P1` or CISA KEV findings appeared on `touched_asset_ids`.
     - `PARTIALLY_CLOSED`: All touched assets are present and a subset of expected findings closed (`> 0` closed, `> 0` remaining) with `0` new `P1`/KEV regressions.
     - `UNRESOLVED`: All touched assets are present, `0` expected findings resolved, and `0` new `P1`/KEV regressions occurred.
     - `UNVERIFIED_ASSET_MISSING`: One or more `touched_asset_ids` are missing from the target run's `assets` table (preventing host-dropped or empty scans from minting false `VERIFIED_CLOSED` closures).
     - `REGRESSED_OR_NEW_EXPOSURE`: One or more new `P1` or CISA KEV findings introduced on `touched_asset_ids` (takes precedence whenever `disallow_new_p1_or_kev_on_touched_assets` is true).
3. **Scoped MCP Handoff Tool & Hardened Transport (`src/vulnparse_pin/mcp/tools.py`, `server.py`, `src/vulnparse_pin/ui/gui_server.py`)**:
   - Adds write-gated MCP tool `vpp_create_handoff` (initially expanding `vpp mcp` to 11 tools, and subsequently expanded to **13 tools total**: 8 read-only including `vpp_list_triage_runs` + 5 opt-in write including `vpp_create_triage_plan`) guarded by `--mcp-scopes` (`read,export,handoff,defer,scan,triage`; write scopes require `--allow-write`).
   - Hardens `stdio` framing (`8 KiB` `\n`-terminated header cap, `parse_constant` non-finite JSON rejection) and HTTP handling (bracketed IPv6 `Host` parsing, `--allowed-host` explicit allowlisting while blocking wildcard `0.0.0.0`/`::` host headers, `Sec-Fetch-Site`, `Origin`, `Referer`, constant-time `X-VPP-CSRF`, and deferred `Expect: 100-continue` checks).
   - Adds GUI **Handoff Builder** (`gui_create_handoff`), **Shadow-IT Quick-Tag** (`gui_promote_shadow_asset` -> `GUI_ASSET_RULE_PROMOTED`), and read-only **Copy GitOps Fragment YAML** (`gui_render_decision_fragment`) endpoints.
4. **Zero-Server GitOps Overlays (`assets.d/` & `decisions.d/`) and OCC (`src/vulnparse_pin/core/assets_context.py`, `deferral_tx.py`)**:
   - `discover_yaml_overlay_files()` extends `--assets` and `--decisions` across CLI, MCP, GUI, and TUI to load immediate `*.yaml`/`*.yml` files in lexicographic order.
   - Fails closed on symlinked paths/fragments, non-regular files, `32 MiB` per-file or `64 MiB` (`MAX_YAML_OVERLAY_DIR_BYTES`) directory caps, and conflicting duplicate IDs or `defaults` keys across fragments; computes single-pass parse+hash aggregate SHA-256 digests (`runs.assets_sha256`, `runs.decisions_sha256`).
   - Adds zero-DB-write fragment emission (`vpp defer --output-fragment` / `--fragment-dir`, `vpp_propose_deferral` fragment mode, `gui_render_decision_fragment`) protected by `assert_fragment_target_not_protected()` against overwriting `.vpp.db`, dotfiles, `.git/`, or monolithic configs.
   - Enforces directory-locked `.vpp.lock` serialization (`locked_yaml_target`) and Optimistic Concurrency Control (`--expected-sha256`, `expected_decisions_sha256` / `expected_assets_sha256`, and HTTP `ETag` / `If-Match` -> `409 Conflict`) with atomic YAML + DuckDB rollback.

## Alternatives Considered

1. **Require a centralized REST/PostgreSQL server for multi-team deferrals and remediation tracking**:
   - *Pros:* Traditional centralized locking.
   - *Cons:* Violates VulnParse-Pin's offline-first, zero-server architecture and breaks air-gapped Git PR/MR audit trails.
2. **Pass raw scanner JSON/Markdown directly into agent PR prompts without sanitization or deterministic verification**:
   - *Pros:* Simpler exporter code.
   - *Cons:* Exposes AI coding agents to terminal/ANSI/bidirectional/fence prompt-injection payloads hidden inside scanner strings and provides no machine-verifiable post-patch closure proof.

## Consequences

**Positive:**
1. Engineering and AI agent workflows gain a signed, prompt-sanitized remediation contract and deterministic `VERIFIED_CLOSED` proof gate in CI.
2. Teams collaborate in Git via conflict-checked `assets.d/` and `decisions.d/` fragments without running any central policy server.
3. Scoped MCP tokens (`--mcp-scopes`) and OCC (`409 Conflict`) enforce least privilege and prevent concurrent overwrite races.

**Negative:**
1. Adds the `remediation_handoffs` DuckDB table (`schema.sql` expanded alongside `vex_statements` and `triage_runs` to 17 tables total) and new `REMEDIATION_HANDOFF_CREATED` / `GUI_ASSET_RULE_PROMOTED` ledger event types.
2. Multi-fragment overlay directories require teams to avoid conflicting duplicate `id`s across separate YAML files (by design, fail-closed).

## Compatibility & Licensing Impact

- Classification: `additive`
- Affected contracts: `remediation_handoff.schema.json` (`RemediationHandoff@1.0`), `remediation_handoffs` DuckDB table (auto-migrated cleanly on open; read-only queries tolerate legacy DBs via `_table_exists()`), `vpp export` (`handoff-json`, `agent-pr-bundle`, selector/HMAC/webhook flags), `vpp diff` (`--verify-handoff`, `--base`, `--target`, `--fail-on handoff-unverified`), `vpp defer` (`--output-fragment`, `--fragment-dir`, `--expected-sha256`), `vpp mcp` (`vpp_create_handoff`, `--mcp-scopes`, `--allowed-host`), and `--assets`/`--decisions` directory support.
- Clean-room Apache-2.0 dependency compliance verified: `yes` (pure Python stdlib + existing Apache-2.0/MIT/BSD core deps).
- Migration guidance: Existing single-file `assets.yaml` and `decisions.yaml` workflows and legacy `.vpp.db` files continue working without breaking changes; teams can split rules incrementally into `assets.d/` and `decisions.d/` directories.

## Test and Validation Plan

1. **Contract & schema tests**: `RemediationHandoff@1.0` Draft 2020-12 schema validation, canonical SHA-256 & HMAC verification, all 5 `DiffEngine` verification statuses, `assets.d/`/`decisions.d/` lexicographic merge + single-pass SHA-256, and fragment export parity (`tests/test_remediation_handoff.py`, `tests/test_gitops_overlays_and_occ.py`).
2. **Security / adversarial tests**: Prompt-injection ANSI/bidi/fence stripping, tampered `handoff.json` and missing/wrong HMAC rejection, `--mcp-scopes` least-privilege refusal, wildcard `Host` blocking, `409 Conflict` OCC mismatch checks, symlink/size-cap/protected-path fragment refusal (`tests/test_remediation_handoff.py`, `tests/test_mcp_server.py`, `tests/test_gui_server.py`).
3. **Runtime verification**: End-to-end closed-loop `VERIFIED_CLOSED` checks in `benchmarks/accuracy/run_accuracy_suite.py`, `benchmarks/bench_scale.py --lifecycle` (up to `1,000,000` raw findings), and an isolated 15-service multi-subnet container fleet.

## Rollout and Rollback

- **Rollout:** Shipped enabled in `v2.2.0`; single-file YAML configs remain default-compatible while `assets.d/`/`decisions.d/`, `--format handoff-json|agent-pr-bundle`, and `--mcp-scopes` are opt-in per workflow.
- **Rollback:** Continue using single-file `assets.yaml`/`decisions.yaml` and omit `--verify-handoff` / `vpp_create_handoff`; `vpp mcp` remains read-only (`read` scope) unless `--allow-write` is passed.

## References

- [Remediation Handoff and GitOps Workflows](../Remediation%20Handoff%20and%20GitOps%20Workflows.md)
- [Accuracy and Validation Benchmarks](../Accuracy%20and%20Validation%20Benchmarks.md)
- [ADR-0003: Agentic MCP Server (`vpp mcp`) & SEP-1865 Workbench Seam](ADR-0003-mcp-agentic-seam.md)
- [ADR-0006: OCSF Cloud Ingestion, VEX Governance & Extended Threat-Intel Seam](ADR-0006-ocsf-and-vex-governance.md)
