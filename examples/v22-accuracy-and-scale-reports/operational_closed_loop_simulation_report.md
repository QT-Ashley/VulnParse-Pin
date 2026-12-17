# VulnParse-Pin v2.2.0-rc1 — Operational Closed-Loop Fleet Validation Report

> **Plain-English Summary:** Static parser tests only prove a tool can read files; they do not prove it can guide an engineering team from discovery through real patching and cryptographic closure proof. This report documents our **Layer 4** closed-loop exercise across **15 isolated services spanning 3 segmented subnets**, demonstrating fail-closed CI blocking before patching (`UNRESOLVED`, exit `2`), surgical dependency remediation on `3` CISA KEV services, and tamper-evident Wave 2 closure verification (`VERIFIED_CLOSED`, exit `0`). It also cross-references the companion 6-scanner Wave 1 -> Wave 2 validation showcase.

Back to report pack index: [`README.md`](README.md) | Structured JSON: [`sanitized_v22_benchmark_summary.json`](sanitized_v22_benchmark_summary.json)

---

## Sanitized 15-Service, 3-Subnet Fleet Topology

All addresses and hostnames below use strictly **RFC 5737 TEST-NET** documentation CIDRs (`198.51.100.0/24`, `203.0.113.0/24`, `192.0.2.0/24`) and **RFC 2606** `*.example.invalid` names:

| Subnet Tier & CIDR | Hostname | IP Address | Inventory Status | Role in Exercise | Wave 1 KEVs | Wave 2 KEVs |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| Edge DMZ (`198.51.100.0/24`) | `edge-01.example.invalid` | `198.51.100.10` | `matched` | KEV-planted Log4j service (CVE-2021-44228, log4j-core 2.14.1) | `1` | `0` |
| Edge DMZ (`198.51.100.0/24`) | `edge-02.example.invalid` | `198.51.100.11` | `matched` | KEV-planted Log4j service (CVE-2021-44228, log4j-core 2.14.1) | `1` | `0` |
| Edge DMZ (`198.51.100.0/24`) | `edge-03.example.invalid` | `198.51.100.12` | `matched` | Non-KEV npm service (intentionally unpatched control) | `0` | `0` |
| Edge DMZ (`198.51.100.0/24`) | `edge-04.example.invalid` | `198.51.100.13` | `matched` | Non-KEV npm service (intentionally unpatched control) | `0` | `0` |
| Edge DMZ (`198.51.100.0/24`) | `edge-05.example.invalid` | `198.51.100.14` | `matched` | Clean decoy (0 CVEs in Wave 1 and Wave 2) | `0` | `0` |
| Internal App Tier (`203.0.113.0/24`) | `internal-01.example.invalid` | `203.0.113.10` | `matched` | Non-KEV Python service (intentionally unpatched control) | `0` | `0` |
| Internal App Tier (`203.0.113.0/24`) | `internal-02.example.invalid` | `203.0.113.11` | `matched` | Non-KEV Python service (intentionally unpatched control) | `0` | `0` |
| Internal App Tier (`203.0.113.0/24`) | `internal-03.example.invalid` | `203.0.113.12` | `matched` | Non-KEV Python service (intentionally unpatched control) | `0` | `0` |
| Internal App Tier (`203.0.113.0/24`) | `internal-04.example.invalid` | `203.0.113.13` | `matched` | Non-KEV Python service (intentionally unpatched control) | `0` | `0` |
| Internal App Tier (`203.0.113.0/24`) | `internal-05.example.invalid` | `203.0.113.14` | `matched` | Clean decoy (0 CVEs in Wave 1 and Wave 2) | `0` | `0` |
| Data & Shadow Tier (`192.0.2.0/24`) | `data-01.example.invalid` | `192.0.2.10` | `matched` | KEV-planted Log4j data service (CVE-2021-44228, log4j-core 2.14.1) | `1` | `0` |
| Data & Shadow Tier (`192.0.2.0/24`) | `data-02.example.invalid` | `192.0.2.11` | `matched` | Non-KEV data service (intentionally unpatched control) | `0` | `0` |
| Data & Shadow Tier (`192.0.2.0/24`) | `data-03.example.invalid` | `192.0.2.12` | `matched` | Clean decoy (0 CVEs in Wave 1 and Wave 2) | `0` | `0` |
| Data & Shadow Tier (`192.0.2.0/24`) | `shadow-01.unmanaged.example.invalid` | `192.0.2.13` | `unmatched_shadow` | Unmanaged Shadow IT node flagged unmatched_shadow | `0` | `0` |
| Data & Shadow Tier (`192.0.2.0/24`) | `shadow-02.unmanaged.example.invalid` | `192.0.2.14` | `unmatched_shadow` | Unmanaged Shadow IT node flagged unmatched_shadow | `0` | `0` |

---

## End-to-End Closed-Loop Remediation Walkthrough

### Stage 1 — Wave 1 Baseline Scan (`fleet-wave1`)

- **Asset Accuracy:** Ingested all **`15` distinct services** (`13` matched inventory assets + `2` unmanaged Shadow IT nodes flagged `unmatched_shadow`) with **`0.0%` false merges**.
- **Zero False Positives on Clean Decoys:** All `3` clean decoys (`edge-05.example.invalid`, `internal-05.example.invalid`, `data-03.example.invalid`) reported **`0` CVE findings**.
- **Active KEV Identification:** Surfaced all **`3` active CISA KEV findings** (`CVE-2021-44228`) across `edge-01.example.invalid`, `edge-02.example.invalid`, and `data-01.example.invalid`.

### Stage 2 — Signed `RemediationHandoff@1.0` Bundle Generation

Exported a cryptographically signed `agent-pr-bundle` targeting all CISA KEV findings (`--goal clear-kev`) using HMAC-SHA256:

```bash
vpp export --portable --db .vpp.db --run-id fleet-wave1 \
  --format agent-pr-bundle --goal clear-kev \
  --handoff-hmac-env VPP_HANDOFF_HMAC_KEY \
  --output agent_pr_bundle
```

- **Bundle Deliverables:** Generated `handoff.json`, `PR_BRIEF.md`, `CHECKLIST.md`, and `SHA256SUMS` scoped cleanly to **`kev_cleared: 3`** across **`assets_touched: 3`**.

### Stage 3 — Pre-Patch Fail-Closed Gate Proof (Negative Control)

Running handoff verification **before** applying any fixes proves that the CI gate blocks unpatched changes fail-closed:

```bash
vpp diff --portable --db .vpp.db --base fleet-wave1 --target fleet-wave1 \
  --verify-handoff agent_pr_bundle/handoff.json \
  --handoff-hmac-env VPP_HANDOFF_HMAC_KEY \
  --fail-on handoff-unverified
```

- **Verified Pre-Patch Result:** Exited with code **`2`** and status **`UNRESOLVED`** (`0/3` targeted KEV findings closed).

### Stage 4 — Real Service Patch Execution

- Remediated `pom.xml` (upgrading/removing vulnerable `log4j-core 2.14.1`) on all 3 KEV-planted services (`edge-01.example.invalid`, `edge-02.example.invalid`, `data-01.example.invalid`).
- Fresh Wave 2 Trivy SARIF scans confirmed **`0` CVEs** on all 3 patched nodes while the intentionally unpatched non-KEV npm, Python, and data services remained open—proving surgical patch scoping.

### Stage 5 — Wave 2 Closure Proof (`VERIFIED_CLOSED`) & HMAC Tamper Check

```bash
vpp diff --portable --db .vpp.db --base fleet-wave1 --target fleet-wave2 \
  --verify-handoff agent_pr_bundle/handoff.json \
  --handoff-hmac-env VPP_HANDOFF_HMAC_KEY \
  --fail-on handoff-unverified
```

| Closed-Loop Verification Metric | Wave 1 (`fleet-wave1`) | Wave 2 (`fleet-wave2`) | Verdict |
| :--- | :---: | :---: | :--- |
| Total Distinct Assets (`matched` / `unmatched_shadow`) | `15` (`13` / `2`) | `15` (`13` / `2`) | All 15 nodes accounted for (`0%` false merges) |
| Active CISA KEV Findings (`CVE-2021-44228`) | `3` | `0` | 100% of targeted KEVs closed |
| New `P1` or CISA KEV Regressions on Touched Assets | — | `0` | Zero regressions introduced |
| Handoff Gate Status (`--fail-on handoff-unverified`) | `UNRESOLVED` (exit `2`) | **`VERIFIED_CLOSED`** (exit `0`) | Fail-closed before patch; verified pass after patch |
| Wrong HMAC Key Tamper Check | — | Non-zero exit (rejected) | Cryptographic signature mismatch fails closed |

---

## Verified Fail-Closed Negative-Control Matrix

A remediation verification gate is only trustworthy if it rejects incomplete fixes, regressions, dropped assets, stale waivers, and conflicting vendor VEX claims. The following negative controls are verified in VulnParse-Pin `v2.2.0-rc1`:

| Control / Status | Relevant Flag | CI Exit Code | Fail-Closed Behavior Verified |
| :--- | :--- | :---: | :--- |
| `UNRESOLVED` | `--fail-on handoff-unverified` | `2` | 0 targeted findings closed before patching; CI blocks merge fail-closed. |
| `PARTIALLY_CLOSED` | `--fail-on handoff-unverified` | `2` | Some targeted findings closed, but one or more targeted findings remain active. |
| `REGRESSED_OR_NEW_EXPOSURE` | `--fail-on handoff-unverified` | `2` | New P1 or CISA KEV appeared on a touched asset; takes precedence even if all original findings closed. |
| `UNVERIFIED_ASSET_MISSING` | `--fail-on handoff-unverified` | `2` | One or more touched assets disappeared from the Wave 2 scan, preventing silent closure by dropping targets. |
| `VEX_CONFLICT_OVERRIDE` | `--vex` | `0` | Vendor not_affected VEX claim conflicted with live evidence or BOD 26-04 guardrails; logged as VEX_CONFLICT_OVERRIDE while keeping the finding active. |
| `stale-assumption` | `--fail-on stale-assumption` | `2` | Prior risk deferral invalidated automatically when KEV, EPSS, exposure, or expiration assumptions drifted between waves. |

---

## Companion Cross-Reference: 6-Scanner Live Wave 1 -> Wave 2 Showcase

For an interactive walkthrough showing full multi-scanner fusion (Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, and Greenbone/OpenVAS), stale-waiver invalidation, Pre-KEV early warnings, and an offline zero-CDN HTML remediation simulator, see `examples/validation-reports/README.md` (`examples/validation-reports/sanitized_metrics_summary.json`):

| Showcase Metric | Verified Value |
| :--- | :--- |
| Sanitized Showcase Topology | `198.51.100.0/24` (`5` assets: `3` managed, `2` Shadow IT) |
| Raw Scanner Evidence -> Deduplicated Backlog | `259` raw rows -> `242` Wave 1 / `243` Wave 2 unique findings (`161` CVEs + `82` exposures) |
| Minimum-Patch-Set Compression | `243` Wave 2 findings collapsed into **`14` ranked remediation actions** |
| Top 3 Actions Impact (`--top 3`) | Resolves **`232` findings** and clears **`95.8%`** of operational risk |
| Clear-KEV Goal Impact (`--goal clear-kev`) | Just **`2` container rebuilds** resolve `135` findings, clear **`100%` of KEVs** (`4 -> 0`), and cut `55.18%` risk |
| Stale-Assumption Gate (`--fail-on stale-assumption`) | Automatically invalidated **`2` stale waivers** and exited **`2`** |
| Cryptographic `RunManifest` Proof (`vpp verify`) | **`PASS`** (100% offline) |
