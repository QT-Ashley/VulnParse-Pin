# CVSS vs VulnParse-Pin: Technical Scoring Comparison

**Objective:** Compare static CVSS-only vulnerability triage against VulnParse-Pin **v2.2.0** (`Apache-2.0`) dual-track scoring (`Scoring@3.0` + bounded VulnCheck KEV++ / ENISA EUVD overlays), Attack Capability Inference (`ACI@2.0` + optional offline `ACIModel` uplift), CISA BOD 26-04 SSVC triage & fail-closed VEX governance (`Triage@2.0`), and cross-run drift/handoff verification (`DiffEngine`).

---

## Why CVSS Alone Fails Operations Teams

CVSS base scores measure **technical severity at disclosure** assuming theoretical worst-case impact. They do not tell you:

1. **Whether exploitation is occurring in the wild** (CISA KEV, verified exploit code, or empirical EPSS v5 exploit probability/percentile).
2. **Whether the vulnerable service is exposed or internal** (`assets.yaml` `internet_facing` + Nmap open-port verification).
3. **Whether a finding is CVE-backed or an exposure/SAST weakness** (Nuclei default-logins/misconfigs, Semgrep/CodeQL SAST rules, uncredentialed banners).
4. **Whether a 60-day deferral or baseline assumption became stale** between scans (KEV addition, EPSS spike, or exposure flip).

VulnParse-Pin **v2.2.0** computes exact **CVSS v2.0, v3.0, v3.1, and v4.0** base scores using a clean-room stdlib-only Apache-2.0 engine (`src/vulnparse_pin/utils/cvss_utils.py`, zero LGPL `cvss` dependency), resolves authoritative provenance (`NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing`), and feeds CVSS into a multi-signal decision pipeline rather than treating CVSS as the final priority.

---

## Concrete Comparison Case Studies (v2.2.0 `Scoring@3.0` + `Triage@2.0`)

### Case Study 1: Low/Medium CVSS, Active Exploitation

**Scenario:** An internet-facing edge service carries **CVE-2020-10148** (CVSS `3.7` Low / or similar Low-CVSS auth bypass) that is listed in **CISA KEV**, has a **verified public exploit**, and has **EPSS v5 = 0.89 (`99th` percentile)**.

| Dimension | CVSS-Only Scanner | VulnParse-Pin v2.2.0 (`Scoring@3.0` + `Triage@2.0`) |
| --- | --- | --- |
| Base CVSS Signal | `3.7` (**Low**) | `3.7` (NVD provenance retained as base input) |
| EPSS v5 Piecewise | Ignored | `+4.82` pts (interpolated on `[0.50→4.2, 1.0→5.0]`) |
| CISA KEV + Verified Exploit | Ignored | `+4.5` (KEV) `+ 0.5` (verified exploit with KEV, non-double-counted) |
| Asset Exposure Bonus | Ignored | `+1.25` (`internet_facing=true`) |
| `raw_risk_score` / `operational_score` | `3.7` static | `14.77 / 16.0` (`Critical` band), **`9.23 / 10.0`** operational |
| SSVC / Remediation SLA | Deferred / ignored (`Low`) | **`P1` (`OAL-1`, `Act`) — `3-day + Forensic Triage`** |

**Outcome:** A CVSS-only workflow ignores a `3.7` finding; VulnParse-Pin surfaces it at the top of the `3-day + Forensic Triage` queue under both `default` and `bod-26-04` profiles.

### Case Study 2: High CVSS (9.8), No Active Exploitation on Internal Asset

**Scenario:** An internal, non-internet-facing host (`internet_facing=false`, `declared_criticality=medium`) has a CVE with **CVSS `9.8`**, **CISA KEV = `false`**, **verified exploit = `false`**, and **EPSS v5 = `0.008` (`< 4%`, `~60th` percentile)**.

| Dimension | CVSS-Only Scanner | VulnParse-Pin v2.2.0 (`Scoring@3.0` + `Triage@2.0`) |
| --- | --- | --- |
| Base CVSS Signal | `9.8` (**Critical**) | `9.8` (authoritative provenance preserved) |
| EPSS v5 Piecewise | Ignored | `+0.36` pts (`0.008 / 0.04 * 1.8`) |
| KEV / Verified Exploit | Ignored | `+0.0` (neither signal present) |
| Asset Exposure Bonus | Ignored | `+0.0` (`internet_facing=false`) |
| `raw_risk_score` / `operational_score` | `9.8` static | `10.16 / 16.0` (`High` band), **`6.35 / 10.0`** operational |
| SSVC / Remediation SLA (`bod-26-04`) | Treated as emergency (`Critical`) | **`P3` (`OAL-3`, `Track`) — `Fix on Upgrade`** *(not `Act` or `60-day`)* |
| SSVC / Remediation SLA (`default`) | Treated as emergency (`Critical`) | **`P3` (`OAL-3`, `Track*`) — `60-day`** |

**Outcome:** Instead of triggering an emergency fire drill for every unexploited CVSS 9.8 internal finding, VulnParse-Pin places it in a scheduled `60-day` / `Fix on Upgrade` queue—and documents the exact rationale in the **Decision Defense Dossier**.

### Case Study 3: Non-CVE Exposure & Static SAST Guardrail (Track B `exposure_weakness`)

CVSS-only tools struggle when findings have **no CVE** (e.g., Nuclei `default-login` templates, exposed `.env` files) or noisy **SAST** findings (e.g., Semgrep rule hits):

- **Nuclei `default-login` on internet-facing asset (`active_dast`, `signal_reliability = 1.0`):** `ACI@2.0` infers `auth_bypass`; Track B scores it into `P1` (`Act`, `3-day + Forensic Triage` under `bod-26-04`) even with zero CVEs.
- **Uncorroborated Static SAST (`static_sast`, `signal_reliability = 0.55`):** `Scoring@3.0` scales raw risk by `0.55`, and `Triage@2.0` enforces the **SAST P1-cap guardrail** (`static_sast_p1_cap: true`), preventing uncorroborated SAST hits from flooding `P1` while permitting corroborated high-confidence internet-facing RCE/SQLi/Auth-Bypass findings (`CWE-78`/`89`/`94`/`287`/`306`/`434`/`502`/`798`/`918`) to escalate.

---

## Side-by-Side Model Comparison

| Capability | Static CVSS Only | VulnParse-Pin v2.2.0 (`Scoring@3.0` + `Triage@2.0`) |
| --- | --- | --- |
| **CVSS Versions & Engine** | Depends on scanner output; often mixed v2/v3 without provenance | Clean-room Apache-2.0 CVSS **v2.0 / v3.0 / v3.1 / v4.0** calculator; `NVD > CNA > GHSA > OSV > Scanner-Supplied > Missing` |
| **Exploitation Likelihood** | Static base severity | **EPSS v5** monotonic piecewise breakpoints + **FIRST percentile** (`>= 90th`, `>= 95th`) + 90-day EPSS velocity (`PreKEVModel`) |
| **Active Exploitation** | Ignored | **CISA KEV** (`+4.5`) + **Verified Exploit** (`+2.0`, or `+0.5` with KEV; zero heuristic double-count) + **VulnCheck KEV++ (`+1.5`) / ENISA EUVD (`+1.0`)** bounded (`<= +1.5`) under `default` only (`0.0` under `bod-26-04` or CISA KEV) |
| **Non-CVE Weaknesses** | Scanner severity label only | **Track B (`exposure_weakness`)** with `ACI@2.0` capabilities/chains & CWE weighting |
| **Detection Confidence** | All scanners treated equally | `signal_reliability` by `detection_mode` (`1.0` DAST/cred, `0.90` SCA, `0.85` banner/`cloud_cspm`, `0.80` network, `0.55` SAST + P1-cap) |
| **Decision & VEX Framework** | Arbitrary severity cutoffs | **`default`** and **`bod-26-04` SSVC** (`Act`, `Attend`, `Track*`, `Track`; `3-day + Forensic Triage`, `14-day`, `60-day`, `Fix on Upgrade`) + fail-closed **OpenVEX / CycloneDX `--vex`** (`VEX_CONFLICT_OVERRIDE`) |
| **Multi-CVE Findings** | Single highest or arbitrary CVE | Stacked decay aggregation (`decay=0.35`, `max_contributors=8`) + secondary-KEV union tracking |
| **Cross-Run Drift, Handoffs & Deferrals** | Manual spreadsheet tracking | **`vpp diff`** + `decisions.yaml`/`decisions.d/` predicates + `--verify-handoff` + fail-closed `--fail-on stale-assumption\|handoff-unverified` CI gate (exit `2`) |
| **Audit Evidence** | Raw export | **Decision Defense Dossier** (HTML/MD), **Executive Roadmap**, `RemediationHandoff@1.0`, & hash-chained **RunManifest v2** (`vex_sha256`) |

---

## v2.2.0 `Scoring@3.0` Formula Reference

By default (`--ml-mode shadow` or `off`), the offline `ACIModel` ML overlay (`ml_uplift`) adds `0.0` points so scores remain strictly deterministic and rule-only. When you opt in with `--ml-mode active`, high-confidence offensive ML capability predictions (not flagged as negated false positives) can contribute up to `1.25` points (`ml_uplift`) before clamping to `16.0`. Under `--profile default` when `not in_kev`, **VulnCheck KEV++** (`+1.5`) and **ENISA EUVD exploited** (`+1.0`) add a bounded `extended_intel_bonus` (capped at `<= +1.5` total; strictly `0.0` under `--profile bod-26-04` and when CISA KEV is active):

```text
Track A (cve_threat):
  cve_raw = cvss_score
          + epss_v5_piecewise(epss_score)          # 0.0..5.0 via (0.04->1.8, 0.10->3.0, 0.50->4.2, 1.0->5.0)
          + (4.5 if in_kev else 0.0)
          + (0.5 if verified_exploit and in_kev else 2.0 if verified_exploit else 0.0)

  stacked_cve_raw = sum(sorted_cve_raw[i] * (0.35 ** i) for i in range(min(n, 8)))
  # extended_intel_bonus is <= 1.5 under default profile when not in CISA KEV (0.0 under bod-26-04)
  # ml_uplift is 0.0 in default shadow/off mode, or up to 1.25 with --ml-mode active
  raw_score = clamp(stacked_cve_raw + (1.25 if internet_facing else 0.0) + criticality_bonus + extended_intel_bonus + ml_uplift, 0.0, 16.0)
  operational_score = (raw_score / 16.0) * 10.0

Track B (exposure_weakness):
  base_score = scanner_cvss_score (or vector) else severity_base[scanner_severity]
  unweighted_raw = base_score + aci_cap_bonus + aci_chain_bonus + cwe_bonus + (1.5 if internet_facing else 0.0)
  # ml_uplift is 0.0 in default shadow/off mode, or up to 1.25 with --ml-mode active
  raw_score = clamp((unweighted_raw * signal_reliability) + ml_uplift, 0.0, 16.0)
  operational_score = (raw_score / 16.0) * 10.0

Risk Bands (raw_score):
  Critical >= 12.8 | High >= 9.6 | Medium >= 6.4 | Low >= 3.2 | Informational < 3.2
```

### Verified Scale & Temporal Accuracy Context

In `benchmarks/accuracy/run_accuracy_suite.py` (`cutoff_year=2025`, see [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md)), `vpp_composite` achieved **`46.03%` alert-volume reduction at 80% recall** (`197` alerts vs. `365` for `CVSS >= 7.0`) on held-out `2025–2026` CVEs, and `benchmarks/bench_scale.py --lifecycle` verified full-lifecycle processing up to **`1,000,000` raw findings** (`560,706` unique) with `VERIFIED_CLOSED` handoff proof. For historical `v2.0` 500k/700k baseline timings, see [Benchmarks](Benchmarks.md).

---

## Boundary: What VulnParse-Pin Does Not Replace

VulnParse-Pin models **asset-context exposure** (`assets.yaml` / `assets.d/` `internet_facing` + Nmap open ports), **fail-closed VEX governance** (`--vex`), and **detection-mode reliability** (`cloud_cspm: 0.85` for OCSF cloud findings), not static AST call-graph reachability or runtime eBPF kernel execution tracing. Treat `Scoring@3.0`, `ACI@2.0`, and `Triage@2.0` as deterministic, audit-defensible prioritization inputs paired with compensating-control validation in `decisions.yaml` / `decisions.d/`.

---

## Appendix: Default v2 `scoring.json` Policy

```json
{
  "version": "v2",
  "epss": {
    "scale": 5.0,
    "min": 0.0,
    "max": 1.0,
    "use_percentile": true,
    "high_cutoff": 0.10,
    "medium_cutoff": 0.04,
    "percentile_high_cutoff": 0.95,
    "percentile_medium_cutoff": 0.90,
    "breakpoints": [
      [0.0, 0.0],
      [0.04, 1.8],
      [0.10, 3.0],
      [0.50, 4.2],
      [1.0, 5.0]
    ]
  },
  "evidence_points": {
    "kev": 4.5,
    "exploit": 2.0,
    "verified_exploit": 2.0,
    "verified_exploit_with_kev": 0.5,
    "heuristic_exploit": 0.0
  },
  "bands": {
    "critical": 12.8,
    "high": 9.6,
    "medium": 6.4,
    "low": 3.2
  },
  "aggregation": {
    "asset_score": "max",
    "finding_cve_score": "stacked_decay",
    "finding_cve_decay": 0.35,
    "finding_cve_max_contributors": 8
  },
  "weights": {
    "epss_high": 1.0,
    "epss_medium": 1.0,
    "kev": 1.0,
    "exploit": 1.0
  },
  "risk_ceiling": {
    "max_raw_risk": 16.0,
    "max_operational_risk": 10.0
  },
  "signal_reliability": {
    "enabled": true,
    "weights": {
      "active_dast": 1.0,
      "credentialed_host": 1.0,
      "sca_container": 0.9,
      "uncredentialed_banner": 0.85,
      "static_sast": 0.55,
      "network_probe": 0.8
    }
  },
  "exposure_track": {
    "severity_base": {
      "critical": 8.5,
      "high": 7.0,
      "medium": 4.5,
      "low": 2.0,
      "informational": 0.5,
      "info": 0.5
    },
    "aci_high_impact_caps": [
      "remote_execution",
      "command_execution",
      "auth_bypass",
      "sql_injection",
      "privilege_escalation",
      "initial_access",
      "deserialization",
      "ssrf"
    ],
    "aci_high_impact_bonus": 3.5,
    "aci_exposure_bonus": 2.0,
    "aci_chain_bonus": 1.0,
    "cwe_high_impact_bonus": 1.5,
    "exposure_bonus": 1.5
  }
}
```
