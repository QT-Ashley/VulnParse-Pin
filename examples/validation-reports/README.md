# VulnParse-Pin v2.1.0 — Sanitized 6-Scanner Validation Showcase

Welcome to the **VulnParse-Pin v2.1.0 Validation Showcase**. This directory contains real, audit-ready deliverables produced by running **VulnParse-Pin (`vpp`)** completely offline across **6 live vulnerability scanners** (Trivy, Grype, OpenGrep SAST, Nuclei, Nmap, and Greenbone/OpenVAS) over two sequential scan waves (`lab-wave-1` -> `lab-wave-2`).

If you only have 60 seconds, start with **[`executive_validation_report.md`](executive_validation_report.md)** or open **[`wave2_remediation_simulator.html`](wave2_remediation_simulator.html)** in any web browser (it works 100% offline with zero external CDN requests).

---

## What This Validation Pack Proves

- **Multi-Scanner Fusion at Real Scale:** `242` Wave 1 findings -> `243` Wave 2 deduplicated findings (`161` CVE threats + `82` exposures/weaknesses) across `5` targets (`3` managed, `2` Shadow IT).
- **Minimum-Patch-Set Compression:** `243` findings collapse into `14` ranked remediation actions. Applying just the **Top 3** container rebuilds removes **95.8%** of total operational risk (232 findings), and **2 actions** clear **100% of CISA KEV** exposures.
- **Falsifiable Deferrals & Pre-KEV Early Warning:** Automatically invalidated **2 stale waivers** (`CVE-2021-33503`) when KEV/EPSS drifted in Wave 2, surfaced **2 Pre-KEV velocity alerts** (`CVE-2023-43804`), and applied `0.55` SAST confidence guardrails so routine static warnings stay capped at `P2`.

---

## File Index

| File | Best Audience | What You Will See Inside |
| :--- | :--- | :--- |
| [`executive_validation_report.md`](executive_validation_report.md) | CISOs, VPs of Engineering, MSP Clients | Plain-English executive summary, Before-vs-After table, Wave 1 -> Wave 2 scorecard, Top remediation actions, and key triage stories. |
| [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) | Executives, Security Leads, Clients | Standalone zero-CDN interactive what-if simulator: toggle patches on/off in your browser to watch KEV, P1, and SLA burn-down update live. |
| [`wave2_executive_roadmap.md`](wave2_executive_roadmap.md) / [`.html`](wave2_executive_roadmap.html) | Security & Engineering Managers | BOD 26-04 / SSVC SLA buckets, owner-grouped remediation batches, Top Minimum Patch Sets, and Pre-KEV breakouts (Markdown + printable HTML). |
| [`wave2_decision_dossier.md`](wave2_decision_dossier.md) / [`.html`](wave2_decision_dossier.html) | Compliance Auditors, AppSec, Analysts | Complete Decision Defense Dossier explaining *why* every finding was prioritized, deprioritized, or invalidated, with full cross-scanner provenance and sealed `RunManifest` digest. |
| [`wave1_to_wave2_diff.md`](wave1_to_wave2_diff.md) | CI/CD & SecOps Teams | Wave 1 -> Wave 2 drift report showing new probes, KEV additions, and invalidated assumptions (`--fail-on stale-assumption`, exit code `2`). |
| [`qbr_simulation_clear_kev.md`](qbr_simulation_clear_kev.md) | QBR & Pentest Outbrief Stakeholders | Side-by-side counterfactual scenarios comparing `--goal clear-kev` vs `--top 3` with exact SLA and risk burn-down tables. |
| [`sanitized_metrics_summary.json`](sanitized_metrics_summary.json) | Automation & Verification Suites | Strict UTF-8 JSON snapshot of all verified Wave 1/Wave 2 counts, scanner breakdowns, assets, remediation actions, and simulation deltas. |

---

## Sanitization & RFC 5737 Topology Note

To keep every report safe to publish and inspect in public repositories:

- All target hosts use **RFC 5737 TEST-NET-2** documentation addresses (`198.51.100.0/24`) and **RFC 2606** `*.example.invalid` names (`edge-api.example.invalid`, `internal-svc.example.invalid`, `juice-shop.example.invalid`, `dvwa.example.invalid`, and `shadow-rogue.example.invalid`).
- All host/container filesystem paths, ephemeral compose hostnames, scan UUIDs, OAuth client identifiers, demo secrets, and raw HTML/Markdown injection payloads in scanner descriptions were deterministically sanitized before `vpp` ingestion and verified fail-closed after rendering.

---

## Reproducing Locally (100% Offline)

Regenerate all 10 files directly from the repository's committed offline corpus:

```bash
python3 scripts/generate_validation_showcase.py
```

Common `vpp` commands illustrated by this validation workflow:

```bash
# Export the offline interactive simulator HTML from an existing workspace
vpp export --portable --db .vpp.db --run-id lab-wave-2 --format simulator-html --output wave2_remediation_simulator.html

# Run a QBR counterfactual simulation to clear all CISA KEV findings
vpp simulate --portable --db .vpp.db --run-id lab-wave-2 --goal clear-kev --output-md qbr_simulation_clear_kev.md

# Compare Wave 1 to Wave 2 and fail CI if any deferral assumption went stale
vpp diff --portable lab-wave-1 lab-wave-2 --db .vpp.db --decisions decisions.yaml --fail-on stale-assumption --output-md wave1_to_wave2_diff.md

# Verify the cryptographic RunManifest and hash-chained ledger
vpp verify --portable wave2_runmanifest.json

# Explore the same run interactively in the built-in local browser workbench
vpp gui --db .vpp.db --run-id lab-wave-2
```
