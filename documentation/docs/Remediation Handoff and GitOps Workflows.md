# Remediation Handoff and GitOps Workflows

VulnParse-Pin `v2.2.0` closes the loop between vulnerability prioritization, engineering remediation, and Git-based governance—without requiring a central database server or SaaS backend.

This guide covers two complementary workflows:

1. **Closed-Loop Remediation Handoffs (`RemediationHandoff@1.0`):** Export a tamper-evident patch contract for engineers or coding agents, apply the fixes, and let `vpp diff` mathematically prove that every expected finding closed without regressions.
2. **Zero-Server GitOps Overlays (`assets.d/` and `decisions.d/`):** Manage asset rules and risk waivers as small, reviewable YAML fragments in Pull Requests / Merge Requests, with fail-closed conflict detection and optimistic concurrency protection.

---

## 1. Closed-Loop Remediation Handoffs (`RemediationHandoff@1.0`)

Traditional vulnerability tools stop once they print a list of CVEs. Teams still have to copy-paste tickets, guess which findings a patch should resolve, and manually check the next scan to see if anything got missed—or broke.

A **`RemediationHandoff@1.0`** contract fixes that gap by packaging:

- **Targeted `Remediation@1.0` Actions:** Ranked package upgrades, container rebuilds, service fixes, or code fixes (`upgrade_package`, `rebuild_image`, `remediate_service`, `fix_code_location`), along with exact CVEs, package PURLs, file paths, and service ports.
- **Sanitized Evidence:** Scanner-supplied titles, summaries, and file paths are stripped of ANSI/control/bidi characters and clearly tagged (`content_trust: untrusted_scanner_fields_sanitized`) with a `sanitization_audit` counter so downstream agents never confuse scanner text with executable instructions.
- **Verification Contract:** The exact list of `expected_closed_finding_ids`, `touched_asset_ids`, and `expected_risk_reduced` used to grade the post-patch scan.
- **Cryptographic Integrity:** Canonical `sha256` payload digest, deterministic `handoff_id` (`hof_v1_<16-hex>`), and optional `hmac-sha256` signature.

### Step 1: Export a Handoff or Agent-PR Bundle (CLI)

Generate a handoff JSON file or a complete `Agent-PR` directory (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS`) from `.vpp.db`:

```bash
# Export an Agent-PR bundle targeting all CISA KEV findings
vpp export --db .vpp.db --format agent-pr-bundle \
  --goal clear-kev \
  --output out/handoff-bundle

# Or select specific actions, top N actions, or a percentage risk cut
vpp export --db .vpp.db --format handoff-json --top 3 -o out/handoff.json
vpp export --db .vpp.db --format handoff-json --action-id act_... --action-id act_... -o out/handoff.json
vpp export --db .vpp.db --format handoff-json --goal risk-pct --target-risk-pct 80 -o out/handoff.json
```

#### Useful Handoff Export Flags (`vpp export`)

| Flag | Purpose |
| --- | --- |
| `--format handoff-json \| agent-pr-bundle` | Write a standalone `handoff.json` or a full 4-file review bundle (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, `SHA256SUMS`). |
| `--goal clear-kev \| clear-p1 \| clear-3day \| clear-pre-kev \| risk-pct` | Automatically select the minimal ranked actions needed to achieve a remediation goal. |
| `--target-risk-pct PCT` | Target risk-reduction percentage in `(0, 100]` (required with `--goal risk-pct`). |
| `--top N` | Select the top `N` (`1..500`) ranked remediation actions (defaults to `3` if no selector is specified). |
| `--action-id ACTION_ID` | Select explicit `Remediation@1.0` action IDs (repeatable). |
| `--handoff-hmac-env ENV_VAR` | Sign the handoff with HMAC-SHA256 using the named environment variable (defaults to `VP_HANDOFF_HMAC_KEY` when set). |
| `--webhook-url URL` | Dispatch the signed handoff over pinned-IP HTTPS to a ticketing or automation webhook (blocked when `--offline` is set). |
| `--no-record-handoff` | Skip saving the handoff record and `REMEDIATION_HANDOFF_CREATED` ledger event into `.vpp.db`. |

### Step 2: Verify Closure After Patching (`vpp diff --verify-handoff`)

After engineering applies the patches and runs a follow-up scan into `.vpp.db`, verify the handoff against the new scan run:

```bash
# Ingest post-patch scans into the same workspace
vpp scan scans/wave2/*.sarif --assets assets.d/ --decisions decisions.d/ --db .vpp.db --run-id wave2

# Verify the handoff and fail CI (exit 2) unless every expected finding is closed cleanly
vpp diff --db .vpp.db --base wave1 --target wave2 \
  --verify-handoff out/handoff-bundle/handoff.json \
  --fail-on handoff-unverified
```

*(Note: `--base` and `--target` are convenient option aliases for positional `base` and `target` arguments on `vpp diff`. You can also pass a stored `hof_v1_...` ID directly to `--verify-handoff`, or pass `--handoff-hmac-env` to require a valid HMAC signature during verification. Ready-to-copy CI pipelines wiring this full loop are available in [`examples/ci/github-actions-vpp-closed-loop-gitops.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) and [`examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml).)*

#### Exact Verification Statuses

`vpp diff` first validates baseline binding (`payload["run_id"] == base_run_id`) and non-empty verification contracts (`expected_closed_finding_ids`, `touched_asset_ids`, and `disallow_new_p1_or_kev_on_touched_assets=True`). It then evaluates every finding in `verification_contract.expected_closed_finding_ids` and checks `touched_asset_ids` in the target run, assigning one of **five deterministic statuses** (listed in evaluation precedence order):

| Status | Meaning | `--fail-on handoff-unverified` Exit Code |
| --- | --- | :---: |
| **`REGRESSED_OR_NEW_EXPOSURE`** | One or more new `P1` or CISA KEV findings appeared on a touched asset (takes highest precedence even if all original findings closed). | `2` (Fail) |
| **`UNVERIFIED_ASSET_MISSING`** | One or more `touched_asset_ids` are absent from the target run's `assets` table—preventing empty or host-dropped scans from minting false `VERIFIED_CLOSED` results. | `2` (Fail) |
| **`VERIFIED_CLOSED`** | All touched assets are present in the target run, all expected findings are absent or validly `mitigated`, and `0` new `P1` or CISA KEV exposures appeared. | `0` (Pass) |
| **`PARTIALLY_CLOSED`** | All touched assets are present and some expected findings closed, but one or more targeted findings remain active (with `0` new `P1`/KEV regressions). | `2` (Fail) |
| **`UNRESOLVED`** | All touched assets are present, `0` expected findings were resolved, and `0` new `P1`/KEV regressions occurred. | `2` (Fail) |

### Creating Handoffs via MCP (`vpp_create_handoff`) or Browser GUI

- **MCP (`vpp mcp --allow-write --mcp-scopes read,handoff`):** Agents can call `vpp_create_handoff` (13 total MCP tools: 8 read-only + 5 write-gated) with `goal`, `top_n`, `action_ids`, `output_path`, `bundle_dir`, `hmac_env`, and `record_in_db`, and verify later using the read-only `vpp_diff_and_drift` tool (`verify_handoffs`, `fail_on="handoff-unverified"` or `"triage-unverified"`).
- **Scoped Least Privilege:** Use `--mcp-scopes` (`read,export,handoff,defer,scan,triage`) when launching `vpp mcp --allow-write` so an agent that only needs to create handoffs cannot trigger scans, build triage kits, or modify deferrals.
- **BOD 26-04 3-Day Forensic Triage Integration:** Scope a pre-patch collection kit directly to a handoff (`vpp triage plan --handoff hof_v1_...` or `vpp_create_triage_plan` with `handoff_id`), seal collected evidence (`vpp triage pack --db .vpp.db`), and emit clean-verdict GitOps decision fragments (`--emit-decision-fragment decisions.d/`, refused unless verdict is `CLEAN_NO_IOC_DETECTED`) or attach `--triage-manifest` + `--asset-id` on `vpp defer` so `Triage@2.0` verifies `forensic_evidence` against `triage_runs`. Check 3-day triage coverage in CI with `vpp diff --fail-on triage-unverified`.
- **Browser GUI (`vpp gui`):** Open the **What-If Simulator** or **Exports & Proof** view to use the **Handoff Builder** modal—preview projected impact read-only, download `handoff.json` or `PR_BRIEF.md` in memory, or persist a recorded handoff when launched with `--allow-write`.

> [!NOTE]
> **Remote `vpp gui` / `vpp mcp` Authentication (`--auth-token-env` & `--allowed-host`):** Non-loopback HTTP binds require `--auth-token-env <ENV_VAR>` (pointing to a secret `>= 16` characters). When `--auth-token-env` is active, every HTTP route—including `GET /`, `/healthz`, and `/api/*` (`vpp gui`) as well as MCP `streamable-http` endpoints—strictly enforces `Authorization: Bearer` authentication and returns **`401 Unauthorized`** for missing or invalid tokens. In this mode, `vpp gui` automatically suppresses launching a local browser and prints reverse-proxy / `Authorization: Bearer` connection instructions; **never embed secrets in URLs**. Use repeatable `--allowed-host <HOST>` to explicitly allowlist `Host`/`Origin` headers (required for unspecified wildcard binds such as `0.0.0.0` or `::`, while wildcard literals remain rejected from host headers).

---

## 2. Zero-Server GitOps Overlays (`assets.d/` & `decisions.d/`)

Single monolithic `assets.yaml` and `decisions.yaml` files create Git merge conflicts when multiple teams propose asset tags or CVE deferrals at the same time. In `v2.2.0`, every `--assets` and `--decisions` flag across `vpp scan`, `vpp diff`, `vpp ui`, `vpp gui`, `vpp export`, `vpp assets`, and `vpp mcp` accepts **either a single file or a directory** (`assets.d/` / `decisions.d/`).

### How Overlay Directories Work

```text
security-policy/
├── assets.d/
│   ├── 00-defaults.yaml
│   ├── 10-edge-gateway.yaml
│   └── 20-payments-prod.yaml
└── decisions.d/
    ├── dec-cve-2023-38545-internal-app-9a4c11e2.yaml
    └── dec-cve-2024-90001-staging-db-31f08b14.yaml
```

1. **Deterministic Lexicographic Loading:** Immediate `*.yaml` and `*.yml` files inside the directory are discovered and merged in strict lexicographic filename order (`00-...`, `10-...`, `20-...`). Dotfiles (such as `.vpp.lock` or `.gitkeep`) are ignored, and subdirectories are not traversed.
2. **Fail-Closed Conflict Detection:** If two fragments define the same `id` (or conflicting `defaults` keys in `assets.d/`) with different content, `vpp` immediately aborts instead of silently picking one winner. Identical duplicate entries are deduplicated cleanly.
3. **Symlink & Size Safety:** Any symlinked directory, symlinked fragment, non-regular file (FIFO/device/socket), fragment over `32 MiB`, or directory over `64 MiB` is rejected fail-closed.
4. **Single-Pass Aggregate SHA-256:** Each fragment is read once into memory for both YAML parsing and hashing, producing a deterministic aggregate SHA-256 recorded in DuckDB (`runs.assets_sha256`, `runs.decisions_sha256`) and `RunManifest`.

### Generating Reviewable PR Fragments (`vpp defer`, MCP & GUI)

Instead of editing `.vpp.db` or overwriting a shared `decisions.yaml`, generate a standalone, schema-validated fragment for Pull Request review:

```bash
# Write <decision_id>.yaml directly into decisions.d/ without touching DuckDB
vpp defer \
  --asset "internal-app-*" \
  --id CVE-2023-38545 \
  --status deferred \
  --rationale "Mitigated by internal reverse proxy; upgrade scheduled in Sprint 42" \
  --owner "platform-sec" \
  --expires 2027-06-01 \
  --in-kev false \
  --max-epss 0.25 \
  --fragment-dir decisions.d/

# Or write to a specific fragment file path
vpp defer ... --output-fragment pr-waivers/curl-deferral.yaml
```

- **MCP (`vpp_propose_deferral`):** Pass `fragment_dir="decisions.d"` or `output_fragment="..."` to emit a validated YAML fragment (`db_mutated: false`) ready for a Git branch / PR without mutating `.vpp.db`.
- **Browser GUI (`vpp gui`):** Even in **default read-only mode** (without `--allow-write`), clicking **Copy GitOps Fragment YAML** invokes the read-only `gui_render_decision_fragment` endpoint, validating all predicates and rendering clean `decisions.d/<id>.yaml` YAML in memory with zero disk or database writes.
- **Shadow-IT Quick-Tag (`vpp gui --allow-write`):** Promote unmatched Shadow IT hosts straight from the **Assets & Shadow IT** tab into `assets.yaml` or `assets.d/`, logging a hash-chained `GUI_ASSET_RULE_PROMOTED` ledger event.

### Optimistic Concurrency Control (`--expected-sha256` / `409 Conflict`)

When teams or agents update shared `decisions.yaml` / `decisions.d/` or `assets.yaml` / `assets.d/` targets directly, VulnParse-Pin protects against silent lost updates:

- **Directory File Lock (`.vpp.lock`):** Directory mutations acquire an advisory lock on `.vpp.lock` inside the overlay directory and perform atomic write + DuckDB rollback if any step fails.
- **CLI (`vpp defer --expected-sha256 <digest>`):** Verifies the current on-disk `decisions` SHA-256 before writing; if another user modified the policy first, `vpp defer` aborts without overwriting their changes.
- **MCP (`vpp_propose_deferral`):** Accepts `expected_decisions_sha256` / `expected_sha256` and rejects stale writes fail-closed when the on-disk decisions digest has changed.
- **GUI (`vpp gui`):** Supports `expected_decisions_sha256` / `expected_assets_sha256` / `expected_sha256` and HTTP `ETag` / `If-Match` headers, returning **HTTP `409 Conflict`** with the current on-disk digest when stale state is detected.

---

## Related Documentation

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [ADR-0005: Remediation Handoff (`RemediationHandoff@1.0`) & Zero-Server GitOps Seam](adr/ADR-0005-remediation-handoff-and-gitops.md)
- [GitHub Actions Closed-Loop GitOps CI Template](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml)
- [GitLab CI Closed-Loop GitOps CI Template](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml)
- [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)
- [Workflow Examples](Workflow%20Examples.md)
- [Configs Reference](Configs.md)
- [Security Features](Security%20Features.md)
