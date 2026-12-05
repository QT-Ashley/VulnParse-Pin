> **Executive Reader Summary — Wave 1 -> Wave 2 Drift & Stale-Assumption Gate**
>
> - Compares `lab-wave-1` (`242` findings) against `lab-wave-2` (`243` findings) with `--fail-on stale-assumption`.
> - Detected **2 invalidated deferrals** (`CVE-2021-33503` entered CISA KEV and crossed its `max_epss: 0.05` predicate) plus **1 new Wave 2 exposure probe**, returning fail-closed CI exit code **`2`**.
> - Demonstrates how falsifiable risk acceptances automatically reopen when real-world exploitation changes.

---
## VulnParse-Pin Scan Diff Summary (`lab-wave-1` -> `lab-wave-2`)

- **Diff ID:** `diff_v2_e1ee35a4ec2fb69911e4`
- **Generated (UTC):** 2026-12-03T03:58:50.942830Z

| Category | Count |
|----------|-------|
| Newly Introduced High-Risk (All New) | **1** (1 total new) |
| Threat-Intel Escalated | **4** |
| Verified Remediated | **0** (patched=0, asset_missing=0) |
| Stale-Assumption Alerts (`invalidated_assumptions`) | **2** |
| Shadow Assets (New / Resolved) | 0 / 0 |

### Stale-Assumption Alerts

> **WARNING:** 2 previously deferred, risk-accepted, or baseline finding(s) breached assumption predicates.

| Finding ID | Asset | CVE | Kind | Decision ID | Violated Predicates | Tier Drift | Reasons |
|------------|-------|-----|------|-------------|---------------------|------------|---------|
| fid_v2_1e518f499e9792b2612c | internal-svc.example.invalid | CVE-2021-33503 | explicit+implicit | dec-lab-urllib3-dos-defer | kev_flipped, epss_exceeded, epss_increased, epss_percentile_increased, verified_exploit_added | P3 -> P1 | kev_flipped: expected in_kev=False, actual=True; epss_exceeded: epss=0.4200 &gt; max_epss=0.0500; Implicit baseline drift (P3 -&gt; P1): in_kev changed False -&gt; True; epss_score increased 0.012 -&gt; 0.42; epss_percentile increased 0.42 -&gt; 0.96; verified_exploit changed False -&gt; True |
| fid_v2_e5e1f25822b04c93b736 | edge-api.example.invalid | CVE-2021-33503 | explicit+implicit | dec-lab-urllib3-dos-defer | kev_flipped, epss_exceeded, epss_increased, epss_percentile_increased, verified_exploit_added | P3 -> P1 | kev_flipped: expected in_kev=False, actual=True; epss_exceeded: epss=0.4200 &gt; max_epss=0.0500; Implicit baseline drift (P3 -&gt; P1): in_kev changed False -&gt; True; epss_score increased 0.012 -&gt; 0.42; epss_percentile increased 0.42 -&gt; 0.96; verified_exploit changed False -&gt; True |

### Newly Introduced High-Risk Findings

| Finding ID | Asset | CVE / Title | Tier / SLA | Op Score | CVSS (Prov) | EPSS | KEV | Status |
|------------|-------|-------------|------------|----------|-------------|------|-----|--------|
| fid_v2_77e0b463926be704de7f | edge-api.example.invalid | CVE-2024-3094 | P1 / 3-day + Forensic Triage | 10.00 | 10.0 (NVD) | 85.4% / 100th | Yes | active |

### Threat-Intel Escalated Findings

| Finding ID | Asset | CVE / Title | Escalation Reasons | Priority (Base -> Target) | Op Score (Base -> Target) | KEV (Base -> Target) |
|------------|-------|-------------|--------------------|---------------------------|---------------------------|----------------------|
| fid_v2_1e518f499e9792b2612c | internal-svc.example.invalid | CVE-2021-33503 | in_kev_added, epss_score_crossed_0.04, epss_score_crossed_0.10, epss_percentile_crossed_0.90, epss_percentile_crossed_0.95 | P3 -> P1 | 5.03 -> 10.00 | False -> True |
| fid_v2_dd38a945499c3717ff93 | internal-svc.example.invalid | CVE-2023-43804 | epss_score_crossed_0.04, epss_score_crossed_0.10, epss_percentile_crossed_0.90, epss_percentile_crossed_0.95 | P2 -> P2 | 7.36 -> 9.68 | False -> False |
| fid_v2_e4cc52ca7d88ccb7f58c | edge-api.example.invalid | CVE-2023-43804 | epss_score_crossed_0.04, epss_score_crossed_0.10, epss_percentile_crossed_0.90, epss_percentile_crossed_0.95 | P1 -> P1 | 8.77 -> 10.00 | False -> False |
| fid_v2_e5e1f25822b04c93b736 | edge-api.example.invalid | CVE-2021-33503 | in_kev_added, epss_score_crossed_0.04, epss_score_crossed_0.10, epss_percentile_crossed_0.90, epss_percentile_crossed_0.95 | P3 -> P1 | 6.43 -> 10.00 | False -> True |

### Verified Remediated Findings

No findings verified remediated in this diff.

