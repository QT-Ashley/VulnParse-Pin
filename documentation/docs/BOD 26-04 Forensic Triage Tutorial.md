# BOD 26-04 Forensic Triage Tutorial

> **IMPORTANT — ASSISTIVE OPERATIONAL GUIDE (NO GUARANTEE OF NON-COMPROMISE OR COMPLIANCE):**
> VulnParse-Pin (`vpp`) is a **decision-support and assistive triage tool**—not an automated incident-response platform, endpoint detection (EDR) agent, or guarantee that a system is free of compromise, unexploitable, or regulatorily compliant.
>
> - A **`CLEAN_NO_IOC_DETECTED`** verdict means only that none of the configured playbook rules matched the bounded point-in-time artifacts you collected. Stealthy, novel, in-memory, kernel-level, or out-of-scope attacker activity can exist without triggering static log or process checks.
> - Prioritization scores, SSVC buckets, ML predictions (`aci_v3_core`, `pre_kev_v1_core`, `triage_archetype_v1_core`), What-If simulations, and generated collector scripts are **starting guides**—never substitutes for independent analyst validation, live threat hunting, change testing, or authorized incident response.
> - **Built to be configured:** VulnParse-Pin ships sensible, conservative defaults, but every organization has different crown jewels, network boundaries, and risk appetites. Review and tune `assets.yaml`, `config.yaml`, `scoring.json`, `tn_triage.json`, `decisions.yaml`, `--ml-mode`, and custom `--playbook-dir` YAML playbooks to match your team's policies.

---

## Why Pre-Patch Forensic Triage Matters (The 72-Hour Dilemma)

CISA Binding Operational Directive (**BOD 26-04**, *Prioritizing Security Updates Based on Risk*), issued on **June 10, 2026**, replaces BOD 19-02 and BOD 22-01, with full Federal Civilian Executive Branch (FCEB) compliance due **December 7, 2026** (and FedRAMP VDR/VER timelines extending into March 2027).

Rather than ranking every CVE strictly by CVSS severity, BOD 26-04 assigns **3-, 14-, 45-, and 90-day** remediation timelines using four practical risk factors:

1. **Public exposure** — Is the vulnerable service reachable from the public internet?
2. **Active exploitation** — Is the CVE listed in the CISA Known Exploited Vulnerabilities (**KEV**) catalog?
3. **Exploit automatability** — Can an attacker exploit it remotely without user interaction?
4. **Technical impact** — Does successful exploitation grant total control (such as remote code execution or administrative takeover)?

When all four factors align, a finding lands in the **3-day (72-hour) tier**—which requires **forensic triage prior to or concurrent with patching**.

Here is the operational trap most teams fall into: **patching or rebooting first can erase the evidence of an active breach.** Restarting a compromised web server, upgrading a container runtime, or rebooting an edge firewall destroys volatile `/proc` process trees, in-memory deleted binaries, active reverse-shell sockets, and ephemeral container layers—leaving an attacker's persistence backdoor behind while the vulnerability scanner turns green.

**What VulnParse-Pin does—and intentionally does NOT do:**

- `vpp triage` **guides and accelerates** CISA's 6-step forensic triage workflow completely offline: scoping exposed hosts, compiling strictly read-only host collection scripts (or manual vendor checklists for edge appliances), evaluating collected logs against transparent offline IOC rules, sealing tamper-evident evidence bundles (`SHA256SUMS` + optional HMAC), and gating emergency 3-day deferrals on verified clean evidence.
- `vpp` **never runs automated patching** and never modifies target hosts. Remediation remains under your engineering and change-management control, paired with **`vpp simulate` / Tab `2. What-If Simulator`** and **`vpp diff --verify-handoff`** so you can plan the smallest effective patch set and prove closure afterward.

> **Important relationship to the What-If Simulator:** Completing forensic triage (even with a `CLEAN_NO_IOC_DETECTED` verdict) does **not** remove findings from **`2. What-If Simulator`** (`vpp simulate`). Forensic triage checks whether a host was already compromised before you patch; the vulnerability itself still requires remediation within the 3-day SLA until it is either patched in a subsequent scan or formally governed in `decisions.yaml` / `decisions.d/`.

---

## End-to-End Architecture at a Glance

`vpp triage` operationalizes CISA's 6 forensic triage steps across three offline subcommands (or interactively inside the built-in browser GUI Tab **`8. Forensic Triage`**):

```text
  vpp scan --profile bod-26-04 --assets assets.yaml --nmap nmap.xml --db .vpp.db
                │
                ▼
  Stage 1: vpp triage plan    ──► CISA Steps 1–4: Isolate 3-day targets, route to playbooks,
                │                 compile read-only .sh / .ps1 scripts or vendor DFIR guides,
                │                 write triage_plan.json + PLAYBOOK.md + guides/ + scripts/
                ▼
      [Collect evidence on targets BEFORE patching or rebooting]
        • Linux hosts       → run generated scripts/collect_linux_<asset>.sh
        • Windows hosts     → run generated scripts/collect_windows_<asset>.ps1
        • Edge appliances   → follow manual vendor export guide guides/PLAYBOOK_<asset>.md
                │
                ▼
  Stage 2: vpp triage pack    ──► CISA Steps 5–6: Verify collection_manifest.json transit hashes,
                │                 evaluate offline IOC rules, assign verdict, seal full kit +
                │                 reports + collected artifacts into TriageEvidenceManifest@1.0
                ▼
  Stage 3: vpp triage verify  ──► Verify SHA256SUMS, canonical digest & optional HMAC signature,
     (or vpp verify)              record VERIFIED status in .vpp.db, gate vpp defer & vpp diff
```

---

## The 7 Shipped CISA 6-Step Playbooks (`TriagePlaybook@1.0`)

VulnParse-Pin ships **7** built-in YAML playbooks designed around common high-impact BOD 26-04 attack surfaces. Each playbook maps directly to CISA's 6 steps: **(1) Scoping**, **(2) Preserve & Collect Evidence**, **(3) Critical Patching & Stabilization**, **(4) Contain & Control**, **(5) Offline Triage Analysis (IOC Rules)**, and **(6) Escalation Decision**.

| Playbook ID | Platform | Collection Mode | Designed For |
| --- | --- | --- | --- |
| `windows_iis_web_rce` | Windows | PowerShell script (`.ps1`) | Internet-facing IIS, Exchange, ASP.NET RCE, web shells, and `w3wp.exe` child shells |
| `linux_service_container_privesc` | Linux | POSIX `/bin/sh` script (`.sh`) | Container escapes (`runc`/`containerd`), exposed web/SSH/Java RCE, deleted-exe implants, and cron/auth persistence |
| `appliance_fortinet_fortios` | FortiOS | Manual vendor DFIR guide (`.md`) | FortiGate / FortiOS SSL-VPN (`sslvpnd` crashes, rogue `super_admin` creation, config backdoors) |
| `appliance_paloalto_panos` | PAN-OS | Manual vendor DFIR guide (`.md`) | GlobalProtect / PAN-OS management plane (`gpsvc`, `authd`, device telemetry command injection, threat logs) |
| `appliance_ivanti_connect_secure` | Ivanti | Manual vendor DFIR guide (`.md`) | Connect Secure / Policy Secure (ICT integrity checker snapshots, web/admin audit logs) |
| `windows_os_baseline` | Windows | PowerShell script (`.ps1`) | General fallback for Windows 3-day findings outside IIS/Exchange |
| `linux_os_baseline` | Linux | POSIX `/bin/sh` script (`.sh`) | General fallback for Linux 3-day findings outside container/web services |

### How Playbook Routing Picks the Right Guide (3-Tier Router)

When you run `vpp triage plan`, every targeted host is routed transparently (and recorded in `triage_plan.json` under `routing_trace`):

1. **Tier 1 — Deterministic Rules (Highest Priority):** Exact CVE matches (for example `CVE-2024-21626` → `linux_service_container_privesc`, `CVE-2021-34473` → `windows_iis_web_rce`, `CVE-2024-21762` → `appliance_fortinet_fortios`) and explicit vendor appliance OS/product indicators.
2. **Tier 2 — Explainable Offline ML (`triage_archetype_v1_core`):** When a brand-new zero-day CVE isn't yet listed in a YAML playbook, the bundled pure-Python logistic model predicts the best matching archetype from sanitized finding text, CWEs, ports, and `ACI` capabilities. It only takes effect when prediction confidence meets or exceeds **`0.65`** (and you can set `--ml-mode shadow` to log predictions without letting ML influence selection, or `--ml-mode off` to disable it completely).
3. **Tier 3 — CWE/ACI Heuristics & Universal OS Baselines:** Falls back cleanly to `windows_os_baseline` or `linux_os_baseline` so every targeted asset receives actionable guidance.

> **Why edge appliances never get shell scripts:** Network firewalls and VPN appliances (FortiOS, PAN-OS, Ivanti) use hardened vendor CLIs and web consoles where arbitrary POSIX/PowerShell scripts are unsafe or unsupported. For `execution_mode: appliance_manual`, `vpp` intentionally generates **zero executable scripts** and outputs a step-by-step vendor DFIR export runbook (`guides/PLAYBOOK_<asset>.md`) that operators or network security teams can follow safely.

---

## Hands-On Walkthrough: Multi-Platform BOD 26-04 3-Day Scenario

Suppose your weekly scan detects internet-facing 3-day KEV findings across three different asset classes in your DMZ:

- **Linux container edge host** (`edge-linux-01.acme.example` — `CVE-2024-21626` `runc` container escape)
- **Windows IIS/Exchange server** (`owa-iis-01.acme.example` — `CVE-2021-34473` ProxyShell RCE)
- **Fortinet FortiGate firewall** (`fw-edge-fg01.acme.example` — `CVE-2024-21762` FortiOS SSL-VPN RCE)

Let's walk through the complete triage lifecycle from initial scan to cryptographic verification and safe patch handoff.

### Phase 1: Scan and Scope Under `--profile bod-26-04`

First, ingest your scanner exports along with your asset context (`assets.yaml` or `assets.d/`) and Nmap open-port scan (`--nmap`) so `vpp` knows which hosts are actually internet-facing:

```bash
vpp scan scans/dmz_nessus.nessus scans/containers_trivy.sarif scans/edge_nuclei.jsonl \
  --nmap scans/dmz_nmap.xml \
  --assets assets.yaml \
  --decisions decisions.d/ \
  --profile bod-26-04 \
  --offline \
  --db .vpp.db \
  --run-id wave-2026-12
```

**Why `assets.yaml` accuracy matters here:** `vpp` cannot guess whether an IP is behind a WAF or directly reachable from the internet unless your `assets.yaml` / `assets.d/` rules and `--nmap` inputs reflect reality. Always double-check **4. Assets & Shadow IT** (or `vpp assets audit`) so unmatched Shadow IT hosts aren't missed.

---

### Phase 2: Compile Your Offline Triage Kit (`vpp triage plan`)

Now generate a deterministic triage plan (`trg_v1_<16-hex>`) and collection kit from `.vpp.db`:

```bash
vpp triage plan \
  --db .vpp.db \
  --run-id wave-2026-12 \
  --strict-4factor \
  --collection-workspace /mnt/forensics/case-2026-12 \
  --min-free-mb 1024 \
  --max-artifact-mb 64 \
  --max-bundle-mb 256 \
  --output-dir out/triage-kit
```

#### Inspecting What `vpp triage plan` Generated

Inside `out/triage-kit/`, you get a self-contained, checksum-sealed kit:

- **`PLAYBOOK.md`** — Master CISA 6-step overview table linking every targeted asset to its assigned playbook, routing tier, generated collector script (or manual DFIR note), and runbook guide.
- **`guides/PLAYBOOK_<asset_slug>.md`** — One complete 6-step DFIR runbook per asset, showing sanitized findings, Step 1 volatility notes, Step 2 artifact collection table, Step 3 pre-patch gate, Step 4 containment checklist, Step 5 automated IOC rules table, and Step 6 escalation criteria.
- **`scripts/collect_linux_<asset_slug>.sh`** and **`scripts/collect_windows_<asset_slug>.ps1`** — Strictly read-only, zero-dependency host scripts. Scanner descriptions and untrusted CVE text are **never** interpolated into collector scripts, preventing command injection (CWE-78).
- **`triage_plan.json`** — Machine-readable `TriagePlan@1.0` contract including canonical `plan_sha256` and full `routing_trace` (showing exact ML probabilities and top feature attributions whenever `triage_archetype_v1_core` ran).
- **`SHA256SUMS`** — SHA-256 digest of every file in the kit.

By default, `vpp triage plan` also records the plan in `.vpp.db`'s `triage_runs` table (`status = PLANNED`) and appends a `TRIAGE_PLAN_CREATED` event to the hash-chained `ledger_events` log. Pass `--no-record` if you want a dry run without writing to `.vpp.db`.

#### Scoping & Safety Flags Worth Knowing

| Flag | When to Use It |
| --- | --- |
| `--strict-4factor` | Enforce all four BOD 26-04 3-day criteria (`in_kev`, `internet_facing`, `automatable`, `technical_impact=total`) strictly instead of matching any `3-day + Forensic Triage` SLA row. |
| `--include-14day` | Extend pre-patch forensic triage to `14-day` BOD 26-04 findings as well (useful for high-value assets). |
| `--asset <id_or_host>` | Scope the kit to one or more specific hosts (repeatable)—recommended when handing separate kits to Linux, Windows, and Network teams. |
| `--cve <CVE-ID>` | Scope to specific CVE(s) (repeatable). |
| `--handoff <id_or_file>` | Tie forensic triage directly to an existing `RemediationHandoff@1.0` (`hof_v1_...` or `handoff.json`) so triage and patch verification share the exact same scope. |
| `--collection-workspace DIR` | Direct target-host collector scripts to write onto a dedicated forensic mount, separate local drive, or isolated staging share (validated against shell metacharacters, traversal, and unsafe root paths). |
| `--min-free-mb`, `--max-artifact-mb`, `--max-bundle-mb` | Protect production hosts from disk exhaustion: collectors abort before writing if free space is below `--min-free-mb`, and cap each artifact and total bundle size cleanly. |
| `--playbook-dir DIR` | Merge your organization's custom `TriagePlaybook@1.0` YAML playbooks with the 7 built-in playbooks. |
| `--ml-mode active\|shadow\|off` | Control `triage_archetype_v1_core` playbook routing (`active` by default; `shadow` records predictions for review without affecting selection; `off` disables ML routing). |

---

### Phase 3: Collect Forensic Evidence **Before** Patching or Rebooting

Hand each team their guide (`guides/PLAYBOOK_<slug>.md`) and script (`scripts/collect_*`) and collect evidence **before** touching packages, restarting services, or rebooting:

#### On Linux Hosts (POSIX `/bin/sh`)

```bash
# Uses the embedded --collection-workspace path, or override explicitly with --workspace-dir:
sh out/triage-kit/scripts/collect_linux_ast-linux-edge-01.sh \
  --workspace-dir /mnt/forensics/case-2026-12/ast-linux-edge-01
```

The collector reads `/proc` process trees (including unlinked `/proc/*/exe (deleted)` markers), listening/established sockets, cgroup/mount metadata, bounded auth/web logs, and cron/systemd/SSH persistence files—without modifying host state, rejecting symlinks, checking free space, and writing a SHA-256 `collection_manifest.json`.

#### On Windows / IIS Hosts (PowerShell)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File .\out\triage-kit\scripts\collect_windows_ast-win-iis-01.ps1 `
  -WorkspaceDir D:\Forensics\case-2026-12\ast-win-iis-01
```

The PowerShell collector captures `Win32_Process` lineage, TCP listeners/connections, bounded IIS W3SVC logs, webroot `.aspx`/`.ashx`/script hashes, scheduled tasks/services/Run keys, and security/system event logs—refusing Windows reparse points, enforcing disk-space and byte caps, and sealing `collection_manifest.json`.

#### On Edge Appliances (FortiOS, PAN-OS, Ivanti)

Open `guides/PLAYBOOK_ast-fortigate-01.md` (or PAN-OS / Ivanti) and follow the vendor-specific CLI/GUI export checklist to save the required logs (such as `fortios_syslog.log`, `fortios_crashlog.txt`, and `fortios_admin_audit.log`) into a staging folder named after the asset slug (for example `collected/ast-fortigate-01/`).

> **Multi-asset folder layout tip:** When packing evidence for a **multi-asset** plan, place each host's collected files in its own subfolder named after the asset's `safe_asset_slug` (shown in `PLAYBOOK.md` and `triage_plan.json`), e.g.:
>
> ```text
> collected/
> ├── ast-linux-edge-01/   (contains collection_manifest.json + linux_*.{json,txt,log})
> ├── ast-win-iis-01/      (contains collection_manifest.json + windows_*.{json,log})
> └── ast-fortigate-01/    (contains fortios_*.{log,txt})
> ```
>
> For a **single-asset** plan, you can pass the asset's collected directory directly.

---

### Phase 4: Analyze Artifacts & Seal the Evidence Bundle (`vpp triage pack`)

Move the collected folder (or `.tar.gz`/`.zip` transfer archive) to your offline analyst workstation, set an HMAC signing secret if you want tamper-evident operator attestation, and run `vpp triage pack`:

```bash
export VP_TRIAGE_HMAC_KEY="replace-with-32-byte-random-secret"

vpp triage pack \
  --plan out/triage-kit/triage_plan.json \
  --artifacts-dir collected/ \
  --output-dir out/evidence-bundle \
  --archive out/evidence-bundle.tar.gz \
  --triage-hmac-env VP_TRIAGE_HMAC_KEY \
  --db .vpp.db \
  --fail-on suspicious
```

#### What Happens Inside `vpp triage pack`

1. **Transit Integrity Check:** Verifies every file listed in each host's `collection_manifest.json` against its recorded SHA-256 digest. If a file changed in transit, `vpp` flags a `tamper_anomaly` and automatically escalates the verdict to `SUSPICIOUS_ESCALATE_IR`.
2. **Offline ReDoS-Safe IOC Evaluation:** Runs the matched playbooks' Step 5 rules across the collected artifacts using four deterministic rule types:
   - `process_lineage` — Flags suspicious parent→child spawns (for example `w3wp.exe → powershell.exe` or `runc → sh`).
   - `field_match` — Checks structured JSON fields (for example `deleted_exe == true` or Windows `EventID == 7045`).
   - `line_regex` — Evaluates bounded, non-backtracking regex patterns line-by-line (for example `/proc/self/fd/` escapes, JNDI strings, `sslvpnd` SIGSEGV crashes, or `curl | sh` cron jobs).
   - `file_hash` — Matches known malicious webroot or artifact SHA-256 hashes.
3. **Complete Sealed Evidence Bundle:** Writes both a directory (`out/evidence-bundle/`) and deterministic archive (`out/evidence-bundle.tar.gz`) containing:
   - `TRIAGE_REPORT.md` & `TRIAGE_REPORT.html` — Human-readable forensic report with executive metrics, all sanitized IOC matches, tamper anomalies, missing artifacts, and full artifact inventory.
   - `PLAYBOOK.md`, `guides/PLAYBOOK_*.md`, and `scripts/collect_*` — The full CISA 6-step runbooks and scripts used for the run, preserved alongside the results for future audits.
   - `artifacts/...` — The archived collected logs and snapshots (omitted if you pass `--hash-only-artifacts` for sensitive or very large logs, while still evaluating IOCs and sealing SHA-256 digests).
   - `triage_plan.json`, `triage_evidence_manifest.json` (`TriageEvidenceManifest@1.0`), and `SHA256SUMS` (signed with HMAC-SHA256 when `VP_TRIAGE_HMAC_KEY` is set).

#### Interpreting the Three Possible Verdicts

| Verdict | What Happened | Required Operational Action |
| --- | --- | --- |
| **`CLEAN_NO_IOC_DETECTED`** | All required Step 2 artifacts were present, transit hashes matched, and zero high/critical playbook IOC rules triggered. | **No playbook IOCs observed** (not a guarantee of non-compromise—still apply analyst judgment). Proceed with patching within the 3-day SLA, or—only if patching cannot occur immediately—attach this bundle to an emergency `vpp defer` waiver. |
| **`SUSPICIOUS_ESCALATE_IR`** | One or more `high`/`critical` IOC rules matched, **or** transit tamper anomalies were detected. | **Escalate immediately to Incident Response (IR).** Isolate affected hosts, preserve the sealed bundle, initiate deeper DFIR/memory/network hunting, and follow organizational/CISA incident reporting. Waiver emission (`--emit-decision-fragment` / `vpp defer`) is **strictly blocked**. |
| **`INCONCLUSIVE_MISSING_ARTIFACTS`** | Zero high/critical IOCs matched the files provided, **but** one or more required Step 2 artifacts were missing or unreadable. | **Do not declare the host clean.** Re-collect the missing artifacts (check permissions, log paths, or appliance export steps) and pack a fresh triage plan wave. |

> **Immutability guardrail:** Once a `triage_id` is `PACKED` or `VERIFIED` in `.vpp.db`, `vpp` refuses to overwrite it in place—preserving your audit trail. If you need a second collection wave (for example after fixing missing artifacts or post-patch verification), run `vpp triage plan` to generate a new `triage_id`.

---

### Phase 5: Verify Integrity, Gate Waivers, Simulate Patches & Enforce CI

#### 1. Cryptographically Verify the Sealed Bundle (`vpp triage verify` or `vpp verify`)

Anyone—an IR lead, GRC auditor, or CI runner—can verify a bundle directory, manifest JSON, or `.tar.gz`/`.tgz`/`.tar`/`.zip` archive read-only (and optionally attest `VERIFIED` status into `.vpp.db` when `--db` is passed):

```bash
vpp triage verify out/evidence-bundle.tar.gz \
  --triage-hmac-env VP_TRIAGE_HMAC_KEY \
  --require-hmac \
  --fail-on inconclusive \
  --db .vpp.db

# Or via the unified top-level verifier (auto-detects RunManifest vs TriageEvidenceManifest@1.0):
vpp verify out/evidence-bundle.tar.gz --triage-hmac-env VP_TRIAGE_HMAC_KEY --require-hmac
```

Exit codes are CI-friendly: **`0`** = verified intact and passed `--fail-on` gate; **`1`** = tampering, missing/extra unsealed files, schema failure, or invalid/missing HMAC; **`2`** = bundle is intact, but the verdict triggered `--fail-on suspicious` or `--fail-on inconclusive`.

#### 2. Attach Verified Clean Evidence to a BOD 26-04 Deferral (Only When Necessary)

Under `--profile bod-26-04`, `vpp` refuses to honor a deferral, acceptance, or mitigation on a `3-day + Forensic Triage` finding unless it carries a verified `CLEAN_NO_IOC_DETECTED` `forensic_evidence` block matching a real `triage_runs` row in `.vpp.db`. You can attach it in two ways:

- **Automatic GitOps fragment during clean pack:** Pass `--emit-decision-fragment decisions.d/ --decision-owner secops-lead --decision-expires-at 2027-01-15` to `vpp triage pack` (fails closed with exit `2` unless the verdict is `CLEAN_NO_IOC_DETECTED`).
- **Explicit `vpp defer` with `--triage-manifest`:**

```bash
# Emit a standalone PR fragment for decisions.d/ (zero DB writes — cannot be combined with --db;
# pass --decisions decisions.d/ --db .vpp.db instead if updating your local DB workspace directly)
vpp defer \
  --asset "edge-linux-01*" \
  --asset-id "ast-linux-edge-01" \
  --id "CVE-2024-21626" \
  --status deferred \
  --rationale "Emergency change freeze until 02:00 UTC maintenance window; pre-patch triage verified clean." \
  --owner "secops-lead" \
  --expires "2026-12-20" \
  --in-kev true \
  --internet-facing true \
  --triage-manifest out/evidence-bundle.tar.gz \
  --triage-hmac-env VP_TRIAGE_HMAC_KEY \
  --require-hmac \
  --fragment-dir decisions.d/
```

#### 3. Plan the Patch & Prove Closure (`vpp simulate` + `vpp diff`)

Forensic triage clears the pre-patch gate; now remediate the vulnerability and verify closure across scans:

```bash
# 1. Model the minimal patch set clearing all 3-day / KEV findings:
vpp simulate --db .vpp.db --run-id wave-2026-12 --goal clear-3day

# 2. Enforce forensic triage completeness in CI between waves:
vpp diff --db .vpp.db --base wave-2026-11 --target wave-2026-12 --fail-on triage-unverified
```

`--fail-on triage-unverified` exits with code **`2`** whenever any active 3-day finding lacks verified `CLEAN_NO_IOC_DETECTED` coverage or any linked handoff escalated to IR.

---

## Step-by-Step Browser GUI Walkthrough (`vpp gui` & `--allow-write`)

If you prefer an interactive workbench instead of typing long CLI commands, `vpp gui` includes a dedicated **8. Forensic Triage** tab built into the core install (zero Node, Electron, or external CDN required).

### Read-Only Inspection vs. Write-Enabled Mode

```bash
# Read-only mode (default — safe for reviewing plans, reports, scripts, and verifying bundles):
vpp gui --db .vpp.db --assets assets.yaml --decisions decisions.d/ --workspace-root .

# Write-enabled mode (unlocks compiling kits, packing evidence, attesting VERIFIED in DB, and emitting waivers):
export VP_TRIAGE_HMAC_KEY="replace-with-32-byte-random-secret"
vpp gui --allow-write --db .vpp.db --assets assets.yaml --decisions decisions.d/ --workspace-root .
```

All write paths in `vpp gui --allow-write` stay strictly confined inside `--workspace-root` (symlink-safe, hardlink-safe, atomic rollback on failure, protected against overwriting `assets.yaml`, `decisions.yaml`, or `.vpp.db`).

### Navigating Tab `8. Forensic Triage`

1. **Top KPI Cards & Run Switcher:** Switch runs in the top-right dropdown to see `3-Day Findings`, `Covered by Plan`, `Verified Clean`, `Escalated IR`, `Unverified`, and `Recorded Runs`.
2. **Live Reproducible CLI Command Bar:** As you fill in options in Plan, Pack, or Verify, the top command bar live-renders the exact shell-quoted `vpp triage` CLI command—click **Copy CLI** whenever you want to paste the workflow into a runbook, ticket, or CI script.
3. **Step 1 — Plan & Collection Kit Builder:**
   - Toggle **Strict 4-Factor 3-Day Gate**, **Include 14-Day Tier**, optional **Handoff ID**, **CVE Filter**, **Asset IDs**, **Host Collection Workspace**, **Kit Output Dir**, and **ML Routing Mode**.
   - Click **Preview Plan & Playbooks (Read-Only)** to inspect the full kit in memory with zero disk/DB writes, or click **Compile & Record Triage Kit** (in `--allow-write` mode) to write the kit and record `PLANNED` in `.vpp.db`.
4. **Step 2 — Pack & Analyze Collected Artifacts (`--allow-write`):**
   - Click **Pack** on any `PLANNED` row in **Recorded Forensic Triage Runs** to prefill its `triage_id`, enter your workspace-relative **Collected Artifacts Dir** and **Evidence Output Dir** (plus optional `.tar.gz` archive and `decisions.d` waiver emission), and click **Pack & Analyze Evidence**.
5. **Step 3 — Verify Sealed Evidence Bundle:**
   - Click **Verify** on any `PACKED` or `VERIFIED` row to prefill its bundle path, check **Require HMAC (`VP_TRIAGE_HMAC_KEY`)** if signed, and run **Verify Bundle (Read-Only)** or **Verify & Attest in DB** (`--allow-write`).
6. **Markdown, Playbook & Script Inspector (Right Pane):**
   - Click **Inspect** on any recorded run (`PLANNED`, `PACKED`, or `VERIFIED`) to browse all sealed bundle files in one dropdown: `TRIAGE_REPORT.md`, `PLAYBOOK.md`, per-asset `guides/PLAYBOOK_*.md` (CISA Steps 1–6, Step 2 artifact specs, Step 5 IOC rules), generated `scripts/collect_*.{sh,ps1}`, archived `artifacts/*` logs/JSON, manifests, and `SHA256SUMS`.
   - Click any underlined file path chip inside `PLAYBOOK.md` or `TRIAGE_REPORT.md` (such as `` `guides/PLAYBOOK_ast-linux-edge-01.md` `` or `` `artifacts/ast-linux-edge-01/linux_processes.json` ``) to jump straight to that file, toggle **Raw Source**, or click **Copy** / **Download**.
7. **One-Click Waiver Bridge:** On any `CLEAN_NO_IOC_DETECTED` row, click **Waiver** to jump to the deferral modal with its verified `forensic_evidence` metadata pre-attached.

### MCP Integration (`vpp mcp`)

- **Read-only (`vpp mcp --db .vpp.db`):** AI/IDE assistants can call `vpp_list_triage_runs` (`read` scope) to summarize 3-day readiness KPIs and recorded triage runs.
- **Scoped write (`vpp mcp --allow-write --mcp-scopes read,triage --workspace-root . --db .vpp.db`):** Assistants can call `vpp_create_triage_plan` (`triage` scope) to compile confined collection kits with atomic rollback.

---

## Customizing VulnParse-Pin for Your Organization

VulnParse-Pin ships opinionated defaults tuned for common enterprise and federal environments, **not one-size-fits-all truth**. Every layer of prioritization and forensic triage is configurable:

### 1. Authoring Custom `TriagePlaybook@1.0` YAML Playbooks (`--playbook-dir`)

Place custom YAML playbooks in a local directory (for example `custom_playbooks/`) and pass `--playbook-dir custom_playbooks/` to both `vpp triage plan` and `vpp triage pack`. Custom playbooks are schema-validated fail-closed and can add new CVE mappings, internal service targets, or stricter IOC rules—or override a built-in `playbook_id` with your team's internal IR steps:

```yaml
schema_version: "TriagePlaybook@1.0"
playbook_id: "custom_linux_api_gateway"
title: "Internal API Gateway Pre-Patch Forensic Triage"
description: "Organization-specific BOD 26-04 triage checklist for DMZ Envoy/NGINX gateways."
execution_mode: "host_script"        # or "appliance_manual" for non-shell appliances
target_platform: "linux"             # linux | windows | fortios | panos | ivanti
archetype_id: "linux_service_container_privesc"

match_criteria:
  cves: ["CVE-2026-00001"]
  cwes: ["CWE-78", "CWE-94"]
  aci_capabilities: ["remote_execution"]
  vendor_product_tokens: ["envoy", "kong", "nginx"]
  os_tokens: ["linux", "ubuntu", "rhel"]
  ports: [443, 8443]
  mitre_attack_ids: ["T1190", "T1059.004"]
  mitre_mitigation_ids: ["M1051", "M1030"]

step_1_scoping:
  sla_hours: 72
  exposure_verification:
    - "Confirm external ingress listener and upstream backend pool membership."
  target_services: ["envoy", "nginx"]
  notes:
    - "Collect volatile /proc and proxy access logs BEFORE restarting gateway pods."

step_2_preserve_and_collect:
  - artifact_id: "linux_processes"
    category: "volatile_processes"
    description: "Read-only /proc process tree and deleted-binary check."
    collector_kind: "linux_proc_tree"
    source_spec:
      paths: ["/proc"]
      output_filename: "linux_processes.json"
      expected_format: "json"
    max_bytes: 16777216
    required: true
  - artifact_id: "linux_web_proxy_logs"
    category: "web_logs"
    description: "Bounded gateway access/error logs."
    collector_kind: "linux_web_logs"
    source_spec:
      paths: ["/var/log/nginx/access.log"]
      output_filename: "linux_web_proxy.log"
      expected_format: "log"
      lookback_hours: 336
    max_bytes: 33554432
    required: true

step_3_critical_patching_stabilization:
  pre_patch_gate: "Confirm collection_manifest.json is off-host before patching."
  patch_guidance:
    - "Deploy vendor-patched gateway image and verify via vpp diff --verify-handoff."
  reboot_warning: "Do not recycle pods prior to preserving /proc lineage."

step_4_contain_and_control:
  network_controls: ["Restrict admin port egress to bastion CIDR."]
  credential_actions: ["Rotate gateway TLS keys and OIDC client secrets if suspicious."]
  hva_stabilization: ["Run gateway container with read-only rootfs and non-root UID."]

step_5_triage_analysis:
  - rule_id: "gw_unexpected_shell_spawn"
    title: "Gateway Process Spawned Interactive Shell"
    severity: "critical"
    mitre_attack_id: "T1059.004"
    artifact_ids: ["linux_processes"]
    rule_kind: "process_lineage"
    match:
      parent_names: ["envoy", "nginx"]
      child_names: ["sh", "bash", "curl", "wget"]
    rationale: "API gateway workers should never spawn shells or download utilities."

step_6_escalation_decision:
  escalate_on_severities: ["high", "critical"]
  cisa_reporting_guidance:
    - "Escalate immediately to internal SOC/IR and follow organizational reporting runbooks."
  clean_clearance_criteria:
    - "Required gateway artifacts present, hashes matched, and zero high/critical IOCs triggered."
```

### 2. Tuning Risk Scoring, Exposure, Waivers & ML Behavior

- **Asset Exposure & Criticality (`assets.yaml` / `assets.d/`):** Define accurate `internet_facing`, `criticality`, `cidrs`, `aliases`, `owner`, and `env` rules (or compile them from NetBox, AWS, GCP, Azure, ServiceNow, Qualys, CrowdStrike, CSV, or Nmap via `vpp assets compile`).
- **Scoring & Reliability Weights (`config.yaml`, `scoring.json`, `tn_triage.json`):** Adjust `signal_reliability.weights`, `triage.static_sast_p1_cap`, scoring multipliers, and top-N cutoffs to reflect how your team trusts SAST vs. DAST vs. host scanners (see [Configs](Configs.md) and [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md)).
- **ML Governance (`--ml-mode` & `vpp ml`):** Run `--ml-mode shadow` to log ML archetype predictions without letting ML alter playbook routing, `--ml-mode off` for strictly deterministic rules, or evaluate and recalibrate weights on your own labeled historical tickets with `vpp ml eval` and `vpp ml calibrate` (see [ML Calibration and Benchmarks](ML%20Calibration%20and%20Benchmarks.md)).
- **Falsifiable Waivers (`decisions.yaml` / `decisions.d/`):** Pair every waiver with explicit expiration dates and assumptions (`in_kev`, `max_epss`, `internet_facing`) so `vpp diff --fail-on stale-assumption` automatically flags waivers when conditions change.

---

## Troubleshooting & Common Pitfalls

- **`vpp triage plan` returned `0` targets:** Check that your scan used `--profile bod-26-04`, that affected assets have `internet_facing: true` in `assets.yaml`, and test without `--strict-4factor` (or add `--include-14day`) if your findings meet the 3-day SLA bucket without full 4-factor SSVC metadata.
- **`vpp triage pack` refused to overwrite an existing `triage_id`:** Packed and verified `triage_runs` are immutable by design for audit integrity. Run `vpp triage plan` again to start a new collection wave.
- **Verdict came back `INCONCLUSIVE_MISSING_ARTIFACTS`:** Open `TRIAGE_REPORT.md` → **Missing Required Artifacts** to see which exact Step 2 filename was missing or inside the wrong asset subfolder (`<safe_asset_slug>/`).
- **`--emit-decision-fragment` failed with exit code `2`:** Decision fragments are only emitted when the verdict is `CLEAN_NO_IOC_DETECTED` and the target path is a safe non-hidden, non-protected YAML file or `.d/` directory.
- **Why are triaged findings still visible in `2. What-If Simulator`?** By design! Forensic triage checks for prior compromise; the vulnerability stays in the remediation queue until patched or formally deferred in `decisions.yaml` / `decisions.d/`.

---

## Run the Built-In Offline 6-Scenario Drill

Before rolling `vpp triage` out to production teams, run the bundled offline drill to exercise Windows IIS, live POSIX `/bin/sh` execution on Linux container escape scenarios, FortiOS/PAN-OS/Ivanti manual DFIR exports, HMAC signing, and tamper rejection in ~3 seconds:

```bash
python3 benchmarks/triage_drill/run_bod_26_04_drill.py
```

---

## Related Documentation

- [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md) — Schemas, router internals, CWE-78 compiler guards, ReDoS-safe IOC engine, archive caps, and DB-backed deferral invalidation codes.
- [Known Limitations](Known%20Limitations.md) — Scope boundaries, reachability limits, and assistive decision-support disclaimers.
- [Configs](Configs.md) & [Scoring and Prioritization Deep Dive](Scoring%20and%20Prioritization%20Deep%20Dive.md) — Customizing weights, profiles, and policies for your organization.
- [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md) — Pairing forensic triage with `RemediationHandoff@1.0`, `vpp simulate`, and `decisions.d/` GitOps workflows.
- [Usage](Usage.md) — Full CLI subcommand and flag reference.
