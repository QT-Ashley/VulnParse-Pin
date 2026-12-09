> **Executive Reader Summary — Counterfactual QBR Remediation Scenarios**
>
> - **Scenario A (`--goal clear-kev`):** Applying just **2 container rebuilds** eliminates **100% of CISA KEV** findings (`4 -> 0`), resolves **135 of 243** findings, and reduces total operational risk by **55.2%**.
> - **Scenario B (`--top 3`):** Adding the 3rd ranked image rebuild resolves **232 of 243** findings (`95.5%` of the backlog) and cuts total operational risk by **95.8%** (`1241.97 -> 52.16`).
> - **Try It Interactively:** Open [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) offline to toggle individual actions live during a QBR or engineering sprint planning session.

---

# Counterfactual QBR Remediation Comparison (`--goal clear-kev` vs `--top 3`)

## Side-by-Side Scenario Comparison

| Scenario | Actions Selected | Findings Resolved | Remaining Findings | KEVs Remaining | P1s Remaining | Pre-KEVs Remaining | Operational Risk Reduced |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline (`lab-wave-2`)** | 0 | 0 | 243 | 4 | 27 | 2 | 0.0% (1241.97 total) |
| **Scenario A: `--goal clear-kev`** | 2 | 135 | 108 | 0 | 10 | 0 | **55.2%** (-685.32) |
| **Scenario B: `--top 3`** | 3 | 232 | 11 | 0 | 2 | 0 | **95.8%** (-1189.81) |

---

## Scenario A — Clear All CISA KEV Findings (`vpp simulate --goal clear-kev`)

### VulnParse-Pin Counterfactual Remediation Simulation Memo

- **Run ID:** lab-wave-2
- **Generated At (UTC):** 2026-12-08T06:02:45.992222Z
- **Actions Simulated:** 2
- **Optimization Goal:** clear-kev — **Met** (2 action(s))

#### Executive Delta

| Metric | Before | After | Delta |
|--------|--------|-------|-------|
| Active Findings | 243 | 108 | -135 |
| CISA KEV Findings | 4 | 0 | -4 |
| Priority P1 Findings | 27 | 10 | -17 |
| Priority P2 Findings | 12 | 2 | -10 |
| Pre-KEV Breakout Signals | 2 | 0 | -2 |
| Total Operational Risk | 1241.97 | 556.65 | -685.32 (55.2%) |

#### Selected Remediation Actions

| Rank | Action ID | Type | Title | Target | Findings | Assets | KEV | P1 | Pre-KEV | Risk Reduced | Cum. Share |
|------|-----------|------|-------|--------|----------|--------|-----|----|---------|--------------|------------|
| 1 | rem_6669fca5a4b5 | rebuild_image | Rebuild and redeploy image app/edge-api | app/edge-api | 117 | 1 | 3 | 16 | 1 | 609.01 | 49.0% |
| 2 | rem_93e0e7f60740 | rebuild_image | Rebuild and redeploy image app/internal-svc | app/internal-svc | 18 | 1 | 1 | 1 | 1 | 76.31 | 55.2% |

#### SLA Bucket Shift

| SLA Bucket | Before | After | Resolved |
|------------|--------|-------|----------|
| 3-day + Forensic Triage | 6 | 2 | 4 |
| 14-day | 21 | 8 | 13 |
| 60-day | 12 | 2 | 10 |
| Fix on Upgrade | 204 | 96 | 108 |

#### Priority Tier Shift

| Priority Tier | Before | After | Resolved |
|---------------|--------|-------|----------|
| P1 | 27 | 10 | 17 |
| P2 | 12 | 2 | 10 |
| P3 | 175 | 85 | 90 |
| P4 | 29 | 11 | 18 |

#### Top Asset Risk Reduction

| Asset | Inventory Status | Findings (Before -> After) | Risk Before | Risk After | Risk Reduced |
|-------|------------------|----------------------------|-------------|------------|--------------|
| edge-api.example.invalid | matched | 120 -> 3 | 623.57 | 14.55 | 609.01 |
| juice-shop.example.invalid | matched | 97 -> 97 | 504.48 | 504.48 | 0.00 |
| internal-svc.example.invalid | matched | 18 -> 0 | 76.31 | 0.00 | 76.31 |
| shadow-rogue.example.invalid | unmatched_shadow | 6 -> 6 | 32.27 | 32.27 | 0.00 |
| dvwa.example.invalid | unmatched_shadow | 2 -> 2 | 5.33 | 5.33 | 0.00 |

#### Residual KEV & Pre-KEV Guardrail

- **Residual Active KEVs (0):** None — all active CISA KEV findings are resolved.
- **Residual Active Pre-KEV Signals (0):** None — all active Pre-KEV breakout signals are resolved.

---

## Scenario B — Top 3 Minimum-Patch Actions (`vpp simulate --top 3`)

### VulnParse-Pin Counterfactual Remediation Simulation Memo

- **Run ID:** lab-wave-2
- **Generated At (UTC):** 2026-12-08T06:02:46.129840Z
- **Actions Simulated:** 3

#### Executive Delta

| Metric | Before | After | Delta |
|--------|--------|-------|-------|
| Active Findings | 243 | 11 | -232 |
| CISA KEV Findings | 4 | 0 | -4 |
| Priority P1 Findings | 27 | 2 | -25 |
| Priority P2 Findings | 12 | 2 | -10 |
| Pre-KEV Breakout Signals | 2 | 0 | -2 |
| Total Operational Risk | 1241.97 | 52.16 | -1189.81 (95.8%) |

#### Selected Remediation Actions

| Rank | Action ID | Type | Title | Target | Findings | Assets | KEV | P1 | Pre-KEV | Risk Reduced | Cum. Share |
|------|-----------|------|-------|--------|----------|--------|-----|----|---------|--------------|------------|
| 1 | rem_6669fca5a4b5 | rebuild_image | Rebuild and redeploy image app/edge-api | app/edge-api | 117 | 1 | 3 | 16 | 1 | 609.01 | 49.0% |
| 2 | rem_93e0e7f60740 | rebuild_image | Rebuild and redeploy image app/internal-svc | app/internal-svc | 18 | 1 | 1 | 1 | 1 | 76.31 | 55.2% |
| 3 | rem_8b17be4b4d76 | rebuild_image | Rebuild and redeploy image app/juice-shop | app/juice-shop | 97 | 1 | 0 | 8 | 0 | 504.48 | 95.8% |

#### SLA Bucket Shift

| SLA Bucket | Before | After | Resolved |
|------------|--------|-------|----------|
| 3-day + Forensic Triage | 6 | 1 | 5 |
| 14-day | 21 | 1 | 20 |
| 60-day | 12 | 2 | 10 |
| Fix on Upgrade | 204 | 7 | 197 |

#### Priority Tier Shift

| Priority Tier | Before | After | Resolved |
|---------------|--------|-------|----------|
| P1 | 27 | 2 | 25 |
| P2 | 12 | 2 | 10 |
| P3 | 175 | 3 | 172 |
| P4 | 29 | 4 | 25 |

#### Top Asset Risk Reduction

| Asset | Inventory Status | Findings (Before -> After) | Risk Before | Risk After | Risk Reduced |
|-------|------------------|----------------------------|-------------|------------|--------------|
| edge-api.example.invalid | matched | 120 -> 3 | 623.57 | 14.55 | 609.01 |
| juice-shop.example.invalid | matched | 97 -> 0 | 504.48 | 0.00 | 504.48 |
| internal-svc.example.invalid | matched | 18 -> 0 | 76.31 | 0.00 | 76.31 |
| shadow-rogue.example.invalid | unmatched_shadow | 6 -> 6 | 32.27 | 32.27 | 0.00 |
| dvwa.example.invalid | unmatched_shadow | 2 -> 2 | 5.33 | 5.33 | 0.00 |

#### Residual KEV & Pre-KEV Guardrail

- **Residual Active KEVs (0):** None — all active CISA KEV findings are resolved.
- **Residual Active Pre-KEV Signals (0):** None — all active Pre-KEV breakout signals are resolved.
