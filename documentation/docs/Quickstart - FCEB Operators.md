# 5-Minute Quickstart: FCEB Operators

Operationalize **CISA BOD 26-04** (`--profile bod-26-04`) inside restricted or air-gapped federal enclaves—isolating urgent **3-day tier** vulnerabilities, collecting pre-patch forensic evidence before remediation destroys volatile artifacts, sealing HMAC-verified evidence bundles, and enforcing auditable waiver gates.

**Who this is for:** Federal Civilian Executive Branch (FCEB) vulnerability management leads, agency SOC/DFIR analysts, FedRAMP/DoD enclave operators, and ISSOs/GRC teams preparing repeatable BOD 26-04 workflows.

**What you'll have in 5 minutes:**

- Verified offline threat-intelligence caches with CISA KEV preserved as the strict statutory boundary.
- A zero-egress `--profile bod-26-04` assessment isolating 3-day and 14-day risk tiers.
- Ready-to-run host collection scripts (`.sh` / `.ps1`) and CISA 6-step vendor DFIR runbooks (`guides/PLAYBOOK_*.md`) for non-shell edge appliances (FortiOS, PAN-OS, Ivanti Connect Secure).
- An HMAC-verified `TriageEvidenceManifest@1.0` bundle linked to `decisions.yaml` and enforced by `vpp diff --fail-on triage-unverified`.

---

## Minute 1 — Stage & Verify Signed Offline Threat Intelligence

On an internet-connected staging workstation, hydrate signed local caches for CISA KEV, FIRST EPSS v5, NVD, and Exploit-DB:

```bash
vpp intel sync
```

Transfer the signed cache directory to your air-gapped enclave over your approved media-transfer process, then confirm offline cache readiness with zero outbound traffic:

```bash
vpp intel status --offline
```

**Statutory boundary guarantee:** Even if you load optional extended feeds (`--vulncheck-kev` or `--euvd`) for analyst context, CISA KEV alone governs BOD 26-04 statutory SLA classification.

---

## Minute 2 — Run Zero-Egress BOD 26-04 Fleet Triage (`vpp scan`)

Ingest your multi-scanner reports, confirmed Nmap perimeter exposure, and authoritative asset inventory with `--offline` and `--profile bod-26-04`:

```bash
# Add --decisions decisions.yaml on future scans once waivers exist
vpp scan nessus.nessus trivy.sarif nuclei.jsonl \
  --nmap dmz_nmap.xml \
  --assets assets.yaml \
  --offline \
  --profile bod-26-04 \
  --db enclave.vpp.db \
  --run-id fy27-w01 \
  --output-dossier out/dossier \
  --output-runmanifest out/runmanifest.json
```

**Why this matters:** `vpp` isolates **3-day tier** findings (publicly exposed assets with active exploitation via CISA KEV or high-reliability active exposure; add `--strict-4factor` on `vpp triage plan` when you want strict 4-factor gating requiring CISA KEV + internet-facing + automatable + `total` technical impact) alongside 14-day tiers, persists the full run in `enclave.vpp.db`, and writes an offline Decision Defense Dossier (`out/dossier.html`) plus a SHA-256 `out/runmanifest.json`.

---

## Minute 3 — Compile Pre-Patch 3-Day Forensic Collection Kits (`vpp triage plan`)

Under BOD 26-04, patching or rebooting a 3-day exposed KEV system *before* triage can wipe volatile memory, process trees, and rotating web/VPN logs needed to prove no prior compromise occurred. Compile a deterministic collection kit **before** applying the patch:

```bash
vpp triage plan \
  --db enclave.vpp.db \
  --run-id fy27-w01 \
  --output-dir out/triage-kit
```

This creates `out/triage-kit/` containing:

- `PLAYBOOK.md` and per-asset CISA 6-step runbooks (`guides/PLAYBOOK_<asset>.md`), including vendor-specific manual DFIR checklists for non-shell edge appliances (FortiOS, PAN-OS, Ivanti Connect Secure).
- Read-only, zero-interpolation collection scripts (`scripts/collect_linux_*.sh` and `scripts/collect_windows_*.ps1`) that write volatile state, logs, and persistence checks to your chosen collection directory.
- `triage_plan.json` and `SHA256SUMS` sealing the entire kit.

> [!TIP]
> Prefer a guided visual workflow instead of memorizing subcommand flags? Open Tab **8. Forensic Triage** in the local browser workbench (`http://127.0.0.1:8787`, zero external calls):
>
> ```bash
> vpp gui --db enclave.vpp.db --assets assets.yaml --decisions decisions.yaml --allow-write --workspace-root .
> ```
>
> You can plan kits, inspect every `PLAYBOOK.md`, script, and collected log safely inside the browser, pack/verify evidence bundles, and copy the exact CLI command for audit logs.

---

## Minute 4 — Pack, Analyze IOCs Offline & Verify HMAC-Sealed Evidence

After executing the collection script (or following the appliance DFIR runbook) and staging the collected files under `collected_artifacts/`, seal the evidence directory and archive with an HMAC key, run ReDoS-safe offline IOC triage checks, and verify integrity:

```bash
# Generate or load your agency's HMAC signing secret from your vault/env
export VP_TRIAGE_HMAC_KEY="$(openssl rand -hex 32)"

# Seal playbooks, scripts, collected artifacts, and TRIAGE_REPORT.{md,html}
vpp triage pack \
  --plan out/triage-kit/triage_plan.json \
  --artifacts-dir collected_artifacts/ \
  --output-dir out/evidence \
  --archive out/evidence.tar.gz \
  --triage-hmac-env VP_TRIAGE_HMAC_KEY \
  --db enclave.vpp.db

# Verify archive hashes, HMAC signature, and fail closed (exit 2) if suspicious IOCs were detected
vpp triage verify out/evidence.tar.gz \
  --triage-hmac-env VP_TRIAGE_HMAC_KEY \
  --require-hmac \
  --fail-on suspicious \
  --db enclave.vpp.db
```

Review `out/evidence/TRIAGE_REPORT.md` (or inspect it directly in `vpp gui` Tab **8. Forensic Triage**) to check the verdict (`CLEAN_NO_IOC_DETECTED`, `SUSPICIOUS_ESCALATE_IR`, or `INCONCLUSIVE_MISSING_ARTIFACTS`) and confirm every CISA 6-step artifact was captured cleanly before patching proceeds.

---

## Minute 5 — Govern 3-Day Waivers & Enforce Continuous Audit Gates

If an emergency change freeze or operational constraint requires a documented short-term deferral on a 3-day finding, attach your HMAC-sealed evidence bundle via `vpp defer --triage-manifest` so BOD 26-04 triage evaluation (`Triage@2.0`, including DB refresh during `vpp defer --db`) verifies DB-backed `CLEAN_NO_IOC_DETECTED` `forensic_evidence` (omitting verified evidence invalidates 3-day deferrals as `forensic_triage_missing`):

```bash
vpp defer \
  --db enclave.vpp.db \
  --run-id fy27-w01 \
  --asset "edge-gw-01" \
  --id CVE-2024-3400 \
  --status deferred \
  --owner "soc-ir-lead" \
  --rationale "Emergency change window pending; virtual patch active and pre-patch triage clean" \
  --expires 2026-12-20 \
  --triage-manifest out/evidence/triage_evidence_manifest.json \
  --triage-hmac-env VP_TRIAGE_HMAC_KEY \
  --require-hmac \
  --decisions decisions.yaml
```

Enforce continuous BOD 26-04 compliance across scans and verify your read-only evidence trail:

```bash
# Fail (exit 2) if any 3-day finding lacks a verified forensic triage run
# (--re-enrich works on both single-run and multi-run workspaces and honors --profile/--offline)
vpp diff --db enclave.vpp.db \
  --re-enrich \
  --profile bod-26-04 \
  --decisions decisions.yaml \
  --offline \
  --fail-on triage-unverified

# Read-only SHA-256 verification of the scan RunManifest
vpp verify out/runmanifest.json
```

---

## Customizing Playbooks & Important Assistive-Guide Disclaimer

Out-of-the-box BOD 26-04 defaults and the `7` shipped `TriagePlaybook@1.0` YAML playbooks provide a practical baseline—tailor them to your enclave by customizing `assets.yaml`, `decisions.yaml`, `--collection-workspace`, `--strict-4factor`, and organization-specific `--playbook-dir` YAML playbooks (see [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md)).

> [!WARNING]
> **Assistive Guide Only — Not a Guarantee of Non-Compromise or Regulatory Compliance:**
> VulnParse-Pin's BOD 26-04 triage workflow, ML archetype router (`triage_archetype_v1_core`), generated collectors, and offline IOC analysis are **assistive readiness and collection guides**—never a guarantee that a host or edge appliance is uncompromised or satisfies every agency/CISA reporting obligation.
>
> - A **`CLEAN_NO_IOC_DETECTED`** verdict means only that the bounded point-in-time files you collected did not match the playbook's configured heuristic patterns. Rootkits, memory-only implants, cleared logs, or novel attacker tradecraft can still evade pattern checks.
> - Always perform independent human SOC/DFIR investigation, full EDR/SIEM correlation, and authorized CISO/incident-response sign-off before declaring an asset clean or authorizing operational deferrals.

---

## Next Steps

- [BOD 26-04 Forensic Triage Tutorial](BOD%2026-04%20Forensic%20Triage%20Tutorial.md) — In-depth step-by-step operator tutorial, GUI Tab 8 walkthrough, and custom `TriagePlaybook@1.0` YAML authoring guide
- [Forensic Triage Technical Deep Dive](Forensic%20Triage%20Technical%20Deep%20Dive.md) — Playbook schema contract, ReDoS bounds, collector hardening, and DuckDB `triage_runs` architecture
- [Deployment Options](Deployment%20Options.md) — Air-gapped wheelhouses, read-only containers, and enclave deployment models
- [RunManifest Overview](RunManifest.md) — Understanding SHA-256 hash-chained decision ledgers and read-only audit verification
- [Known Limitations](Known%20Limitations.md) — Explicit DFIR, reachability, and compliance scope boundaries
