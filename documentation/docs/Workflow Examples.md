# Workflow Examples

This guide provides plain-English, end-to-end recipes for **VulnParse-Pin v2.2.0 (`vpp`)** across all six operational workflows—from a 60-second solo triage demo to scoped AI coding agents, VEX-enforced CI gates, zero-server GitOps teams, Cloud OCSF + 11-source CMDB pipelines, and federal/air-gapped enclaves.

All 14 CLI subcommands (`scan`, `demo`, `diff`, `ui`, `gui`, `export`, `verify`, `defer`, `intel`, `ml`, `mcp`, `simulate`, `assets`, `triage`) pair directly with the runnable configs, CI templates, and shell scripts in [`examples/`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md).

> **Honest Reachability Boundary:** `vpp` evaluates **Network & Operational Reachability** using confirmed Nmap open ports (`--nmap`), declarative `assets.yaml` / `assets.d/` exposure rules, OpenVEX/CycloneDX VEX claims (`--vex`), `ACI@2.0` / `ACI@3.0` capability inference, and `detection_mode` Signal Reliability weighting. It does **not** perform AST source-code call-graph reachability or eBPF kernel execution tracing.

## At-a-Glance Workflow Map

| Operational Domain | What It Solves | Primary Subcommands |
| --- | --- | --- |
| **1. Daily Analyst, Solo SecOps, Pentester & MSP Triage** | Collapse noisy multi-scanner exports, model patch impact interactively, and deliver client roadmaps & QBRs offline | `vpp demo`, `vpp gui`, `vpp ui`, `vpp simulate`, `vpp scan`, `vpp export` |
| **2. Scoped MCP & AI Coding / Remediation Agents** | Give IDE/coding agents a read-only policy rail or least-privilege handoffs with prompt-injection sanitization and post-patch verification | `vpp mcp`, `vpp export --format agent-pr-bundle`, `vpp diff --verify-handoff` |
| **3. CI/CD & DevSecOps Pipelines (GitHub Actions & GitLab CI)** | Gate PRs/MRs on SARIF, Cloud OCSF, OpenVEX/CycloneDX (`VEX_CONFLICT_OVERRIDE`), and stale waivers without blocking on noise | `vpp scan`, `vpp verify`, `vpp diff --fail-on ... --output-pr-comment` |
| **4. Multi-User Team GitOps Collaboration (`assets.d/` & `decisions.d/`)** | Eliminate YAML merge conflicts by reviewing small per-asset and per-waiver fragments in Git PRs with fail-closed safety | `vpp defer --fragment-dir`, `vpp gui`, `vpp scan --assets ... --decisions ...` |
| **5. Cloud CSPM (OCSF `2002`/`2003`) & Enterprise CMDB Pipelines** | Fuse AWS/GCP/Azure OCSF streams with 11 CMDB/cloud inventory compilers and catch Shadow IT automatically | `pull_cmdb_snapshot.py`, `vpp assets compile\|audit\|bootstrap`, `vpp scan` |
| **6. Production, Federal (`--profile bod-26-04`) & Air-Gapped Enclaves** | Enforce BOD 26-04 SLAs, run 3-day pre-patch forensic triage, transfer signed threat-intel/triage bundles across air gaps, tune 1M-scale DuckDB jobs, and monitor drift | `vpp intel sync`, `vpp scan --profile bod-26-04 --offline`, `vpp triage`, `vpp diff --re-enrich`, `vpp verify` |

---

## 1. Daily Analyst, Solo SecOps, Pentester & MSP Triage

### 60-Second Offline `vpp demo` & Built-In `vpp gui` / `vpp ui`

Use `vpp demo` to try VulnParse-Pin **100% offline** with bundled Nessus XML, Trivy SARIF, Nuclei JSONL, Semgrep SARIF, Nmap XML, `assets.yaml`, `decisions.yaml`, and miniature EPSS v5 / KEV / NVD / GHSA snapshots—without touching any production cache or database.

```bash
# Core install already includes vpp gui (browser workbench); add [ui] for the Textual TUI
pipx install "vulnparse-pin[ui]"

# Run the offline walkthrough and open the built-in 8-tab browser GUI (127.0.0.1:8787, read-only)
vpp demo --gui --profile bod-26-04 --output-dir vpp_demo_output --db .vpp-demo.db

# Or open the Textual terminal TUI instead
vpp demo --profile bod-26-04 --output-dir vpp_demo_output --db .vpp-demo.db
```

For headless terminals or CI validation without launching any interactive UI (`--gui` cannot be combined with `--no-ui`):

```bash
vpp demo --no-ui --profile bod-26-04 --output-dir vpp_demo_output --db .vpp-demo.db
vpp verify vpp_demo_output/runmanifest.json
```

`vpp demo` writes `dossier.md`, `dossier.html`, `executive_roadmap.html`, `remediation_simulator.html` (offline What-If Remediation Simulator), and `runmanifest.json` inside `vpp_demo_output/`.

#### Exploring Workspaces in `vpp gui` (8-Tab Browser Workbench)

Re-open any workspace database directly in your local browser (`vpp gui` works out of the box with zero Node, Electron, or CDN dependencies, and opens **read-only by default**):

```bash
# Read-only exploration (includes live What-If Simulator and Copy GitOps Fragment YAML)
vpp gui --db .vpp-demo.db --assets assets.yaml --decisions decisions.yaml

# Enable write-gated modals (Handoff Builder persistence, Shadow-IT Quick-Tag, and inline deferrals)
vpp gui --db .vpp-demo.db --assets assets.yaml --decisions decisions.yaml --allow-write
```

Inside the 8-tab workbench you can inspect score traces and CVSS provenance, test patch priorities in the **What-If Simulator**, build or persist contracts with the **Handoff Builder**, promote unmanaged nodes with **Shadow-IT Quick-Tag**, generate clean waiver YAML via the read-only **Copy GitOps Fragment YAML** modal, and preview, inspect, compile, pack, or verify BOD 26-04 3-day forensic triage kits in **8. Forensic Triage** (complete with a live **Copy CLI** command bar).

#### Exploring Workspaces in `vpp ui` (Keyboard-Driven Terminal TUI)

```bash
vpp ui --db .vpp-demo.db --output-dir vpp_demo_output
```

Key bindings available inside `vpp ui`:

| Key | Action |
| --- | --- |
| `1` / `2` / `3` / `4` / `0` | Filter by priority tier (`P1`, `P2`, `P3`, `P4`) or `0` to clear filters (auto-switches back to **Findings** if on **Diff**) |
| `t` | Cycle scoring track (`cve_threat` vs. `exposure_weakness`; auto-switches to **Findings**) |
| `k` | Toggle CISA KEV filter (auto-switches to **Findings**) |
| `u` | Toggle `unmatched_shadow` assets filter (auto-switches to **Findings**) |
| `b` | Toggle Pre-KEV breakout watchlist filter (auto-switches to **Findings**) |
| `a` | Toggle `Remediation@1.0` Remediation Plan panel & counterfactual selection |
| `/` | Focus search input (`Esc` returns to table) |
| `i` | Toggle focus between findings table and inspector scroll pane (`Esc` returns to table) |
| `[` / `]` | Previous / next page |
| `r` | Cycle through available scan runs in `.vpp.db` |
| `d` | Switch to Diff tab (`demo-baseline` → `demo-current`) |
| `e` / `E` | Export Decision Defense Dossier for selected finding (`e`) or full run (`E`) |
| `f` | Open interactive deferral modal (`Enter` advances Rationale -> Owner or submits) |
| `?` | Open keybinding help modal (`Esc`, `?`, or `Enter` closes) |
| `q` | Quit |

### Consultant / MSSP Multi-Scanner Assessment & QBR Patch Planning (`vpp simulate`)

For client assessments and quarterly business reviews (QBRs), ingest infrastructure, container, DAST, and Nmap discovery files into one persistent engagement workspace (`.vpp.db`), simulate which minimum patches eliminate the most risk, deliver offline HTML/Markdown reports, and verify remediation on re-test.

- Runnable script: [`examples/workflows/mssp-assessment.sh`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/workflows/mssp-assessment.sh)
- Example configs: [`examples/configs/assets.example.yaml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/configs/assets.example.yaml), [`examples/configs/decisions.example.yaml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/configs/decisions.example.yaml)

```bash
# 1. Initial multi-scanner assessment
vpp scan scans/nessus.xml scans/trivy.sarif scans/nuclei.jsonl \
  --nmap scans/nmap.xml \
  --assets examples/configs/assets.example.yaml \
  --decisions examples/configs/decisions.example.yaml \
  --profile bod-26-04 \
  --run-id assessment-baseline \
  --db engagement.vpp.db \
  --output-dossier out/mssp/dossier \
  --output-runmanifest out/mssp/runmanifest.json \
  --runmanifest-mode expanded \
  --show-ingestion-summary

# 2. Export Executive Client Roadmaps and an offline interactive What-If Simulator HTML
vpp export --db engagement.vpp.db --run-id assessment-baseline \
  --format roadmap-html --output out/mssp/executive_roadmap.html
vpp export --db engagement.vpp.db --run-id assessment-baseline \
  --format roadmap-md --output out/mssp/executive_roadmap.md
vpp export --db engagement.vpp.db --run-id assessment-baseline \
  --format simulator-html --output out/mssp/remediation_simulator.html

# 3. Run read-only QBR counterfactual simulations ("What clears all KEVs or cuts 80% of risk?")
vpp simulate --db engagement.vpp.db --run-id assessment-baseline \
  --goal clear-kev --output-md out/mssp/qbr_kev_plan.md
vpp simulate --db engagement.vpp.db --run-id assessment-baseline \
  --goal risk-pct --target-risk-pct 80 \
  --output-md out/mssp/qbr_80pct_plan.md \
  --output-json out/mssp/qbr_80pct_plan.json \
  --output-html out/mssp/qbr_simulator.html

# 4. Audit inventory coverage & verify RunManifest cryptographic integrity (read-only)
vpp assets audit --db engagement.vpp.db --run-id assessment-baseline \
  --assets examples/configs/assets.example.yaml --output-md out/mssp/assets_audit.md
vpp verify out/mssp/runmanifest.json

# 5. Re-test engagement & verify remediation velocity
vpp scan scans/retest_nessus.xml scans/retest_trivy.sarif \
  --nmap scans/nmap.xml \
  --assets examples/configs/assets.example.yaml \
  --decisions examples/configs/decisions.example.yaml \
  --profile bod-26-04 \
  --run-id assessment-retest \
  --baseline-run-id assessment-baseline \
  --db engagement.vpp.db \
  --output-dossier out/mssp/retest_dossier \
  --output-runmanifest out/mssp/retest_runmanifest.json

vpp diff assessment-baseline assessment-retest \
  --db engagement.vpp.db \
  --decisions examples/configs/decisions.example.yaml \
  --fail-on stale-assumption \
  --output-md out/mssp/retest_diff.md \
  --output-json out/mssp/retest_diff.json
```

---

## 2. Scoped MCP & AI Coding / Remediation Agents

AI coding assistants and IDE agents work best when they can inspect prioritized vulnerabilities, pull clean patch checklists, and verify their own fixes—without quietly editing risk waivers or falling for malicious text embedded in scanner descriptions.

### Read-Only IDE Guardrail & Least-Privilege `--mcp-scopes`

By default, `vpp mcp` opens DuckDB strictly read-only and exposes only the **8 read-only inspection, simulation, diff, triage-readiness, and verification tools**:

- `vpp_run_overview`, `vpp_query_findings`, `vpp_explain_finding`, `vpp_remediation_plan`, `vpp_simulate_remediation`, `vpp_diff_and_drift` (supports `re_enrich=True` and `fail_on="triage-unverified"`), `vpp_verify_manifest`, and `vpp_list_triage_runs`.

When you opt in to writes with `--allow-write`, use `--mcp-scopes` to grant only the write capabilities the agent actually needs (`export`, `handoff`, `defer`, `scan`, `triage`, making **13 total tools** across the 6 valid scopes `read,export,handoff,defer,scan,triage`):

```bash
# Default read-only stdio guardrail for IDEs (zero writes allowed)
vpp mcp --db .vpp.db

# Least-privilege agent: allow reading + sealing RemediationHandoff@1.0 bundles only
# (blocks scan ingestion, deferral writes, and general dossier exports)
vpp mcp --db .vpp.db \
  --allow-write \
  --mcp-scopes read,handoff \
  --assets assets.d/ \
  --decisions decisions.d/ \
  --workspace-root .
```

> **Prompt-Injection Defense (`_content_trust`):** Every scanner-derived text field returned by `vpp mcp` (such as CVE titles, descriptions, and file paths) is stripped of ANSI/control/bidi characters and tagged with `_content_trust="untrusted_scanner_fields_sanitized"`, instructing agents to treat scanner prose strictly as untrusted evidence rather than executable commands.

### Closed-Loop `agent-pr-bundle` Handoff & Post-Patch Verification

Generate a signed `RemediationHandoff@1.0` bundle (`handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, `SHA256SUMS`), pass `PR_BRIEF.md` and `CHECKLIST.md` to a coding agent or developer PR, and prove mathematically after re-scanning that every targeted finding closed without regressions:

```bash
# 1. Seal an Agent-PR bundle targeting all CISA KEV findings
export VP_HANDOFF_HMAC_KEY="replace-with-handoff-signing-secret"
vpp export --db .vpp.db \
  --run-id wave1 \
  --format agent-pr-bundle \
  --goal clear-kev \
  --output out/handoff_kev

# 2. After the developer or coding agent patches and Wave 2 scans finish, verify closure
vpp scan scans/wave2.sarif --assets assets.d/ --decisions decisions.d/ \
  --db .vpp.db --run-id wave2 --baseline-run-id wave1
vpp diff wave1 wave2 \
  --db .vpp.db \
  --verify-handoff out/handoff_kev/handoff.json \
  --fail-on handoff-unverified
```

If every targeted finding is resolved and zero new `P1` or CISA KEV regressions appear on touched assets, `vpp diff` reports **`VERIFIED_CLOSED`** (`exit 0`). Incomplete fixes (`PARTIALLY_CLOSED`, `UNRESOLVED`), new regressions (`REGRESSED_OR_NEW_EXPOSURE`), or missing Wave 2 targets fail closed with `exit 2`.

### Remote HTTP MCP & GUI Behind an Authenticating Reverse Proxy

Whenever you expose `vpp mcp --transport streamable-http` or `vpp gui` over a network interface (or non-loopback host), require Bearer authentication with `--auth-token-env` and pin accepted `Host`/`Origin` headers with `--allowed-host`:

```bash
export VPP_HTTP_TOKEN="replace-with-at-least-16-char-random-secret"

# Hardened streamable-http MCP server
vpp mcp --db .vpp.db \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8765 \
  --auth-token-env VPP_HTTP_TOKEN \
  --allowed-host localhost \
  --allowed-host vpp-mcp.internal.example.invalid \
  --allow-write \
  --mcp-scopes read,handoff \
  --assets assets.d/ \
  --decisions decisions.d/ \
  --workspace-root .

# Hardened remote GUI workbench behind an authenticating reverse proxy
vpp gui --db .vpp.db \
  --host 127.0.0.1 \
  --port 8787 \
  --auth-token-env VPP_HTTP_TOKEN \
  --allowed-host localhost \
  --allowed-host vpp-gui.internal.example.invalid \
  --assets assets.d/ \
  --decisions decisions.d/
```

> **Important Reverse-Proxy Note:** When `--auth-token-env` is active on `vpp gui`, automatic browser launching is **suppressed** and all routes require an `Authorization: Bearer <token>` header injected by your authenticating reverse proxy or HTTP client (tokens are never placed in URLs).

---

## 3. CI/CD & DevSecOps Pipelines (GitHub Actions & GitLab CI)

Pair SARIF outputs (Trivy, Grype, Semgrep, OpenGrep, CodeQL), Cloud OCSF exports (`.jsonl.gz`), and VEX documents (`--vex`) in CI so pipelines block real risks—not noise—while writing concise PR summaries.

- GitHub Actions Trivy SARIF starter template: [`examples/ci/github-actions-trivy-vpp.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml) (SHA/digest-pinned Trivy SARIF scan, `assets.d/`/`decisions.d/` auto-detection, `vpp verify`, sealed dossier export, and `vpp diff --fail-on stale-assumption` with fork-PR Step Summary fallback)
- GitLab CI Trivy SARIF starter template: [`examples/ci/gitlab-ci-trivy-vpp.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml) (digest-pinned Trivy and Python images, `assets.d/`/`decisions.d/` auto-detection, MR `policy: pull` cache isolation, `vpp verify`, dossier/roadmap export, and `vpp diff`)
- GitHub Actions closed-loop GitOps starter template: [`examples/ci/github-actions-vpp-closed-loop-gitops.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml) (multi-source `scans/` + `vex/` + Trivy fallback, `assets.d/`/`decisions.d/` auto-detection, Shadow-IT `vpp assets audit --fail-on shadow`, `RemediationHandoff@1.0` `agent-pr-bundle` export, and `--verify-handoff --fail-on handoff-unverified` PR verification)
- GitLab CI closed-loop GitOps starter template: [`examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml) (multi-source `scans/` + `vex/` + Trivy SARIF, `assets.d/`/`decisions.d/` auto-detection, MR `policy: pull` cache isolation, Shadow-IT audit, `RemediationHandoff@1.0` export, and `--verify-handoff --fail-on handoff-unverified`)

```bash
# 1. Produce Trivy SARIF (vuln + misconfig)
trivy fs . --scanners vuln,misconfig --format sarif --output trivy.sarif

# 2. Triage SARIF + Cloud OCSF + OpenVEX/CycloneDX VEX into .vpp.db
mkdir -p out
vpp scan trivy.sarif scans/cloud_ocsf.jsonl.gz \
  --assets examples/configs/assets.example.yaml \
  --decisions examples/configs/decisions.example.yaml \
  --vex app.openvex.json \
  --profile bod-26-04 \
  --db .vpp.db \
  --output-dossier out/dossier \
  --output-runmanifest out/runmanifest.json

# 3. Read-only RunManifest verification
vpp verify out/runmanifest.json

# 4. Evaluate PR delta, stale waivers, and post concise PR Markdown comment (exits 2 on breach)
vpp diff \
  --db .vpp.db \
  --decisions examples/configs/decisions.example.yaml \
  --fail-on stale-assumption \
  --output-pr-comment out/pr_comment.md
```

### How `VEX_CONFLICT_OVERRIDE` Protects CI Pipelines

Vendors and upstream images sometimes ship OpenVEX (`0.2.0`) or CycloneDX VEX (`1.5`/`1.6`) documents claiming `not_affected`. When you pass `--vex` (repeatable for multiple VEX files), VulnParse-Pin applies valid suppressions—but if active CISA KEV status, confirmed exploitation evidence, or BOD 26-04 guardrails contradict a `not_affected` claim, `vpp` triggers **`VEX_CONFLICT_OVERRIDE`**. The finding stays **active** for remediation and the override is recorded in the hash-chained audit ledger and Decision Defense Dossier.

### Available `--fail-on` CI Gate Modes (`vpp diff`)

| `--fail-on` Mode | Triggers `exit 2` When... |
| --- | --- |
| `p1` | Any new or unmitigated `P1` finding is introduced or remains gated |
| `p2` | Any `P1` or `P2` delta breach occurs |
| `kev` | Any active CISA KEV finding appears |
| `pre-kev` | A high-velocity Pre-KEV breakout warning triggers |
| `stale-assumption` | Any deferral/acceptance violates its `assumptions` predicates or expiration date |
| `handoff-unverified` | A `--verify-handoff` contract is `UNRESOLVED`, `PARTIALLY_CLOSED`, `REGRESSED_OR_NEW_EXPOSURE`, or missing touched assets |
| `triage-unverified` | Any BOD 26-04 `3-day + Forensic Triage` finding (in the target run or a `--verify-handoff` contract) lacks a verified `CLEAN_NO_IOC_DETECTED` `triage_runs` record |
| `none` (default) | Report differences without failing the pipeline (`exit 0`) |

---

## 4. Multi-User Team GitOps Collaboration (`assets.d/` & `decisions.d/`)

Instead of editing one monolithic `assets.yaml` or `decisions.yaml` file (and fighting Git merge conflicts across teams), split ownership into small, lexicographically ordered YAML fragments inside `assets.d/` and `decisions.d/`. Every `--assets` and `--decisions` flag across `vpp` accepts either a single file or a directory.

### Zero-DB-Write Fragment Generation & PR Review

```bash
# 1. Emit a reviewable single-decision YAML fragment into decisions.d/ without touching DuckDB
vpp defer \
  --asset "*198.51.100.*" \
  --id CVE-2023-38545 \
  --status deferred \
  --rationale "Internal-only worker behind mTLS; SOCKS5 proxy disabled pending OS rebuild." \
  --owner "core-infra@example.org" \
  --expires "2027-06-01" \
  --in-kev false \
  --max-epss 0.04 \
  --max-epss-percentile 0.85 \
  --internet-facing false \
  --max-cvss 9.8 \
  --fragment-dir decisions.d/

# 2. Or write to a specific PR fragment file path
vpp defer \
  --asset "*198.51.100.*" \
  --id CVE-2024-12345 \
  --status mitigated \
  --rationale "Mitigated by WAF virtual patch pending maintenance window." \
  --owner "platform-sec@example.org" \
  --expires "2027-06-01" \
  --in-kev false \
  --output-fragment decisions.d/dec-waf-cve-2024-12345.yaml

# 3. Scan or diff against the full merged GitOps overlay directories
vpp scan scans/trivy.sarif --assets assets.d/ --decisions decisions.d/ --db .vpp.db
vpp diff --db .vpp.db --decisions decisions.d/ --fail-on stale-assumption --output-md out/waiver_drift.md
```

- **GUI Read-Only Fragment Helper:** Even when `vpp gui` runs in **default read-only mode** (without `--allow-write`), analysts can open a finding and click **Copy GitOps Fragment YAML** to validate predicates and copy clean `decisions.d/<id>.yaml` YAML in memory with zero disk or database writes.
- **Fail-Closed Conflict & Size Safety:** Duplicate decision IDs or conflicting `defaults` keys across fragments abort immediately instead of silently picking a winner. Symlinked directories/files, fragments over `32 MiB`, and directories over `64 MiB` are rejected fail-closed.
- **Optimistic Concurrency Control:** When updating a shared file or overlay directory directly, pass `--expected-sha256 <sha256>` on `vpp defer`, pass `expected_decisions_sha256` / `expected_sha256` on `vpp mcp` (`vpp_propose_deferral`), or send `ETag` / `If-Match` headers (and `expected_decisions_sha256` / `expected_assets_sha256` body keys) in `vpp gui`. If someone else updated the policy first, `vpp` aborts or returns **HTTP `409 Conflict`** rather than silently overwriting their work.

### Automatic Waiver Invalidation Predicates

`DecisionsRegistry` and `DiffEngine` automatically flag violated `assumptions` predicates when reality changes:

- `expired` (`expires_at` date has passed)
- `kev_flipped` (CVE entered CISA KEV when `in_kev: false` was assumed)
- `epss_exceeded` / `epss_percentile_exceeded` (EPSS probability or percentile rose above `max_epss` / `max_epss_percentile`)
- `exposure_flipped` (`assets.yaml` / `assets.d/` or scan context changed `internet_facing`)
- `cvss_exceeded` (effective CVSS base score rose above `max_cvss`)

See [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md) for the full GitOps fragment contract.

---

## 5. Cloud CSPM (OCSF `2002`/`2003`) & Enterprise CMDB Inventory Pipelines

Combine cloud security posture findings (AWS Security Hub, Google Cloud SCC, Azure Defender exported as **OCSF class `2002` Vulnerability Finding** or **`2003` Compliance Finding** in `.json`, `.jsonl`, or bounded `.jsonl.gz`) with automated CMDB asset compilation across **all 11 supported `--source` compilers** so Shadow IT never slips through unmapped.

### Pull CMDB Snapshots, Compile `assets.yaml`, and Audit Shadow IT

1. **Optional HTTPS Snapshot Fetch (`scripts/pull_cmdb_snapshot.py`):** Pull offline snapshots from **ServiceNow**, **Qualys CSAM**, or **CrowdStrike Falcon** using pinned-IP HTTPS (SSRF/rebinding defense, zero redirects, `128 MiB` bounded reads, `0o600` atomic writes):

```bash
# ServiceNow CMDB snapshot (uses SERVICENOW_TOKEN or SERVICENOW_USER + SERVICENOW_PASSWORD)
export SERVICENOW_TOKEN="replace-with-cmdb-read-token"
python3 scripts/pull_cmdb_snapshot.py \
  --provider servicenow \
  --base-url https://acme.service-now.com \
  --output servicenow_snapshot.json
```

See [`scripts/pull_cmdb_snapshot.py`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/scripts/pull_cmdb_snapshot.py) for `qualys` (`QUALYS_USERNAME` / `QUALYS_PASSWORD`) and `crowdstrike` (`CROWDSTRIKE_CLIENT_ID` / `CROWDSTRIKE_CLIENT_SECRET`) options.

2. **Compile & Merge Across All 11 Inventory Compilers (`vpp assets compile`):**

Supported `--source` values (plus `--source auto`, the default):
`netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`.

```bash
# Auto-detect and merge multi-source offline exports into assets.yaml
# (--merge preserves manually pinned criticality, internet_facing, and owner fields)
vpp assets compile ec2_instances.json netbox_devices.csv servicenow_snapshot.json \
  --source auto \
  --default-private-exposure false \
  --merge assets.yaml \
  --output assets.yaml

# Or specify an explicit compiler and CSV column mapping
vpp assets compile custom_hosts.csv --source csv \
  --column-map hostname=fqdn --column-map ip=primary_ip \
  --merge assets.yaml --output assets.yaml
```

3. **Stream Cloud OCSF + Scanner Findings & Audit Inventory Drift:**

```bash
# Ingest Cloud OCSF (.jsonl.gz) alongside scanner outputs and assets.d/
vpp scan cloud_security_hub.ocsf.jsonl.gz scans/trivy.sarif \
  --assets assets.d/ \
  --decisions decisions.d/ \
  --db .vpp.db \
  --run-id cloud-wave1

# Fail CI (exit 2) if unmatched shadow assets exist in .vpp.db
vpp assets audit --db .vpp.db --assets assets.d/ --fail-on shadow --output-md out/assets_audit.md

# Bootstrap reviewable YAML stubs for any remaining unmatched shadow assets
vpp assets bootstrap --db .vpp.db --merge assets.yaml --output assets.yaml
```

---

## 6. Production, Federal (`--profile bod-26-04`) & Air-Gapped Enclaves

### Federal `--profile bod-26-04` SSVC & Extended Threat-Intel Overlays

Use `--profile bod-26-04` to activate CISA BOD 26-04 Stakeholder-Specific Vulnerability Categorization (`Triage@2.0`), mapping **Exposure**, **Exploitation** (`active`, `poc`, `none`), **Automatable**, **Technical Impact**, and **Signal Reliability** into SSVC actions (`Act`, `Attend`, `Track*`, `Track`) and SLA buckets (`3-day + Forensic Triage`, `14-day`, `60-day`, `Fix on Upgrade`).

You can also layer signed **VulnCheck KEV++** (`--vulncheck-kev`) and **ENISA EUVD** (`--euvd`) threat-intel snapshots to enrich priority and evidence context while keeping **CISA KEV as the strict statutory boundary** for BOD 26-04 SLA deadlines:

```bash
# Import offline VulnCheck KEV++ & ENISA EUVD snapshots into HMAC-signed local caches
vpp intel sync --feed vulncheck --vulncheck-kev intel/vulncheck_kev.json
vpp intel sync --feed euvd --euvd intel/euvd_exploited.json

# Or refresh them on a connected staging host (--vulncheck-token-env defaults to VULNCHECK_API_TOKEN)
# vpp intel sync --feed vulncheck --vulncheck-online --vulncheck-token-env VULNCHECK_API_TOKEN
# vpp intel sync --feed euvd --euvd-online

# Score and triage with BOD 26-04 SSVC, Nmap port reconciliation, and extended intel overlays
vpp scan scans/nessus.xml scans/trivy.sarif \
  --nmap scans/nmap.xml \
  --assets examples/configs/assets.example.yaml \
  --decisions examples/configs/decisions.example.yaml \
  --vulncheck-kev intel/vulncheck_kev.json \
  --euvd intel/euvd_exploited.json \
  --profile bod-26-04 \
  --db federal.vpp.db \
  --output-all out/federal/bod_26_04 \
  --output-dossier out/federal/dossier \
  --runmanifest-mode expanded

# Export audit-profile CSV (formula-injection sanitization enabled by default) & verify RunManifest
vpp export --db federal.vpp.db --format csv --csv-profile audit --output out/federal/bod_26_04_audit.csv
vpp verify out/federal/bod_26_04_runmanifest.json
```

> **Static SAST Guardrail:** Under `config.yaml` (`triage.static_sast_p1_cap: true`), findings detected solely by `static_sast` (`signal_reliability = 0.55`) are capped below `P1` unless confirmed by higher-reliability runtime/host evidence or active exploitation context.

### BOD 26-04 3-Day Pre-Patch Forensic Triage (`vpp triage`)

For findings landing in the `3-day + Forensic Triage` bucket (per CISA BOD 26-04, issued June 10, 2026; FCEB compliance deadline December 7, 2026), preserve and analyze host evidence **before** patching:

```bash
# 1. Generate offline 6-step collection kit (Windows .ps1 / Linux .sh / vendor DFIR guides)
vpp triage plan --db federal.vpp.db --output-dir out/federal/triage_plan

# 2. Run the generated collector on each target host before patching, then analyze and seal
export VP_TRIAGE_HMAC_KEY="replace-with-triage-hmac-secret"
vpp triage pack \
  --plan out/federal/triage_plan/triage_plan.json \
  --artifacts-dir collected_artifacts/ \
  --db federal.vpp.db \
  --output-dir out/federal/triage_evidence \
  --archive out/federal/triage_evidence.tar.gz \
  --fail-on suspicious

# 3. Verify bundle integrity & check 3-day triage coverage in CI
vpp verify out/federal/triage_evidence.tar.gz --require-hmac
vpp diff --db federal.vpp.db --fail-on triage-unverified
```

See [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md) for attaching clean `TriageEvidenceManifest@1.0` bundles to 3-day waivers (`vpp defer --triage-manifest ... --asset-id ...`).

### Air-Gapped Intel Transfer, Read-Only Cache Mounts & `vpp verify`

Prepare HMAC-signed threat-intelligence caches on a connected staging host, verify integrity metadata, transfer the bundle across the air gap (or mount the cache directory read-only inside containers), and scan strictly offline with `--portable --enforce-root-read`:

- Runnable script: [`examples/workflows/airgapped-sync-and-scan.sh`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/workflows/airgapped-sync-and-scan.sh)

```bash
# === On connected staging host ===
export VP_FEED_CACHE_HMAC_KEY="shared-staging-enclave-feed-secret"
export VP_SQLITE_HMAC_KEY="shared-staging-enclave-sqlite-secret"

./examples/workflows/airgapped-sync-and-scan.sh stage
# Produces vpp-intel-bundle.tar.gz + vpp-intel-bundle.tar.gz.sha256

# === On air-gapped enclave (same HMAC env vars exported) ===
sha256sum -c vpp-intel-bundle.tar.gz.sha256
export VP_FEED_CACHE_HMAC_KEY="shared-staging-enclave-feed-secret"
export VP_SQLITE_HMAC_KEY="shared-staging-enclave-sqlite-secret"

# Runs:
#   vpp intel status --portable --json
#   vpp scan <inputs...> --offline --kev-source offline --epss-source offline \
#     [--nvd ...] [--ghsa ...] [--osv ...] [--exploit-source offline --exploit-db ...] \
#     --portable --enforce-root-read --output-dossier ... --output-runmanifest ...
#   vpp verify out/airgapped/runmanifest.json --portable --enforce-root-read
./examples/workflows/airgapped-sync-and-scan.sh scan scans/nessus.xml scans/trivy.sarif
```

> **Note on `--enforce-root-read` + `--portable`:** Without `--portable`, `PermFileHandler` anchors `allowed_roots` to the OS user data directory (`~/.local/share/VulnParse-Pin/`), so `--enforce-root-read` rejects scan files under `$PWD`. Pairing `--portable` (`-P`) with `--enforce-root-read` sets `$PWD` as `root_dir`, permitting reads under `$PWD` while blocking reads outside it.
>
> **Note on `--exploit-source offline`:** `cli/args.py` requires `--exploit-db <PATH>` whenever `--exploit-source offline` is passed explicitly. When using the synced cache without a standalone Exploit-DB CSV path, `--offline` alone reads the cached `files_exploit.csv` under `cache/exploit_db/` if present.

### Scheduled KEV / EPSS Drift (`--re-enrich`), DuckDB Memory Tuning & Signed Webhooks

Sync threat-intel feeds on a schedule (`cron`, `systemd` timer, Docker `--read-only`, or Kubernetes `CronJob`), evaluate `vpp diff --fail-on stale-assumption`, and separate operational failures (`exit 1`) from policy drift alerts (`exit 2`).

When `SCAN_FILES` is empty (no new scan reports to ingest), pass `--re-enrich` on `vpp diff` to re-evaluate existing target-run CVEs against freshly synced local KEV/EPSS/NVD caches without mutating frozen historical `runs` rows (works in both 1-run and multi-run `.vpp.db` workspaces):

```bash
vpp intel sync --feed kev
vpp intel sync --feed epss
vpp intel sync --feed nvd --years 2021-2026
vpp diff --db .vpp.db --decisions decisions.yaml --re-enrich --fail-on stale-assumption --output-json out/drift_report.json
```

For large **250,000–1,000,000 finding** workspaces or memory-constrained containers (`4–8 GB` RAM), bound DuckDB's buffer pool and thread count explicitly:

```bash
export VPP_DUCKDB_MEMORY_LIMIT="2GB"
export VPP_DUCKDB_THREADS="4"
vpp scan large_scan.nessus --allow-large --offline --profile bod-26-04 --db large.vpp.db
```

- Runnable script: [`examples/workflows/scheduled-kev-drift-check.sh`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/workflows/scheduled-kev-drift-check.sh)
- Scheduler & container templates: [`examples/deploy/docker-compose.yml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/deploy/docker-compose.yml), [`examples/deploy/k8s-cronjob-vpp-drift.yaml`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/deploy/k8s-cronjob-vpp-drift.yaml), [`examples/deploy/systemd/vpp-drift.service`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/deploy/systemd/vpp-drift.service), [`examples/deploy/systemd/vpp-drift.timer`](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/deploy/systemd/vpp-drift.timer)

```bash
export VP_FEED_CACHE_HMAC_KEY="replace-with-strong-random-secret"
export VP_SQLITE_HMAC_KEY="replace-with-strong-random-secret"
export VP_WEBHOOK_HMAC_KEY="replace-with-strong-random-secret"

# Optional: run script with fresh scan + signed webhook notification for P1 findings
SCAN_FILES="scans/trivy.sarif" \
DECISIONS_FILE="examples/configs/decisions.example.yaml" \
ASSETS_FILE="examples/configs/assets.example.yaml" \
VPP_WEBHOOK_URL="https://hooks.example.org/vpp" \
VPP_WEBHOOK_OAL_FILTER="P1" \
  ./examples/workflows/scheduled-kev-drift-check.sh
```

Direct CLI flags for webhook overrides on `vpp scan` (requires `VP_WEBHOOK_HMAC_KEY` to be set; fails closed if missing/invalid, excludes validly deferred/accepted/mitigated findings, and logs a hash-chained `WEBHOOK_DELIVERY` ledger event):

```bash
vpp scan scans/trivy.sarif \
  --assets examples/configs/assets.example.yaml \
  --decisions examples/configs/decisions.example.yaml \
  --webhook-endpoint https://hooks.example.org/vpp \
  --webhook-oal-filter P1
```

See [Deployment Options — Signed Webhook Receiver Verification](Deployment%20Options.md#8-signed-webhook-receiver-verification) for validating `X-VPP-Signature`, `X-VPP-Timestamp`, and `X-VPP-Nonce`.

---

## Related Documentation

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md)
- [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)
- [Deployment Options](Deployment%20Options.md)
- [Usage Guide](Usage.md)
- [RunManifest Overview](RunManifest.md)
- [Output Interpretation](Output%20Interpretation.md)
- [Runnable Examples Index](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/README.md)
