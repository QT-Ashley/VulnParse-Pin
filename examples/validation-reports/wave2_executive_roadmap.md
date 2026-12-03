> **Executive Reader Summary — Wave 2 Executive Remediation Roadmap**
>
> - Synthesizes **243 Wave 2 findings** across **5 targets** (`3` managed, `2` Shadow IT) into BOD 26-04 SLA buckets and **14 Minimum Patch Set actions**.
> - Highlights **4 CISA KEVs**, **2 Pre-KEV velocity breakouts**, and **2 invalidated deferrals** requiring immediate re-triage.
> - See [`executive_validation_report.md`](executive_validation_report.md) for the plain-English narrative or open [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) for interactive what-if modeling.

---
# Executive Vulnerability Summary & Client Remediation Roadmap

- **Run ID:** lab-wave-2
- **Triage Profile:** bod-26-04
- **Generated At (UTC):** 2026-12-03T03:58:46.844360Z
- **RunManifest Digest:** sha256:7edf27d736177a1f8d7908c3f72343b1d7b9638f3ac6ff0ca14db0e7f8966e44

> **ALERT — 2 INVALIDATED DEFERRAL(S):** Prior risk-acceptance or deferral assumptions no longer hold and require immediate re-triage.

> **INVENTORY GAP WARNING — 2 SHADOW ASSET(S):** Unmatched assets were discovered in scan output outside `assets.yaml`.

## Key Posture Indicators (KPIs)

| Metric | Value |
|--------|-------|
| Total Assets (Matched / Shadow) | 5 (3 / 2) |
| Total Findings (CVE / Exposure) | 243 (161 / 82) |
| Priority Tiers (P1 / P2 / P3 / P4) | 27 / 12 / 175 / 29 |
| CISA KEV / Verified Exploits | 4 / 5 |
| Pre-KEV Early Warning Findings | 2 |
| Invalidated Deferrals / Acceptances | 2 |
| Average / Max Operational Score | 5.15 / 10.00 |

---

## BOD 26-04 / Priority SLA Remediation Roadmap

| SLA Bucket | SSVC Action | Findings | Assets | KEVs | Max Op Score |
|------------|-------------|----------|--------|------|--------------|
| 3-day + Forensic Triage | Act | 6 | 3 | 3 | 10.00 |
| 14-day | Act | 21 | 3 | 1 | 10.00 |
| 60-day | Attend | 12 | 2 | 0 | 9.68 |
| Fix on Upgrade | Track | 204 | 5 | 0 | 10.00 |

### 3-day + Forensic Triage (Act)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_17b3afa558e70329ecba | edge-api.example.invalid | CVE-2021-44228 | platform-sec@secops.example.invalid | P1 | 10.00 | Yes | active |
| fid_v2_77e0b463926be704de7f | edge-api.example.invalid | CVE-2024-3094 | platform-sec@secops.example.invalid | P1 | 10.00 | Yes | active |
| fid_v2_e5e1f25822b04c93b736 | edge-api.example.invalid | CVE-2021-33503 | platform-sec@secops.example.invalid | P1 | 10.00 | Yes | deferred_invalidated |
| fid_v2_ebd76ca15cd8a090e43a | shadow-rogue.example.invalid | VPP Lab Shadow Rogue Unauthenticated Admin Console | Unassigned | P1 | 10.00 | No | active |
| fid_v2_4491bf069b68bdede1cc | juice-shop.example.invalid | Command Injection in marsdb | appsec@secops.example.invalid | P1 | 8.35 | No | active |
| fid_v2_261a248f081f2f59afa5 | edge-api.example.invalid | GHSA-35jh-r3h4-6jhm high vulnerability for lodash package | platform-sec@secops.example.invalid | P1 | 6.86 | No | active |

### 14-day (Act)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_e4cc52ca7d88ccb7f58c | edge-api.example.invalid | CVE-2023-43804 | platform-sec@secops.example.invalid | P1 | 10.00 | No | active |
| fid_v2_1e518f499e9792b2612c | internal-svc.example.invalid | CVE-2021-33503 | core-infra@secops.example.invalid | P1 | 10.00 | Yes | deferred_invalidated |
| fid_v2_dd96111398997d1449be | edge-api.example.invalid | CVE-2021-23337 | platform-sec@secops.example.invalid | P1 | 8.79 | No | active |
| fid_v2_97df41c3c6f44cb48ae9 | edge-api.example.invalid | VPP Lab Exposed Spring Actuator Env | platform-sec@secops.example.invalid | P1 | 8.12 | No | active |
| fid_v2_bebd923672ec07e4ef6a | edge-api.example.invalid | CVE-2024-56201 | platform-sec@secops.example.invalid | P1 | 7.16 | No | active |
| fid_v2_df3acd0bd0d70d7d3f1a | juice-shop.example.invalid | CVE-2021-23337 | appsec@secops.example.invalid | P1 | 6.74 | No | active |
| fid_v2_f2e39257bc777a2144e3 | edge-api.example.invalid | CVE-2024-56326 | platform-sec@secops.example.invalid | P1 | 6.51 | No | active |
| fid_v2_66eb0a40e9acac7f490d | edge-api.example.invalid | CVE-2021-44832 | platform-sec@secops.example.invalid | P1 | 6.27 | No | active |
| fid_v2_24b943623691161d37a4 | edge-api.example.invalid | CVE-2026-21441 | platform-sec@secops.example.invalid | P1 | 6.09 | No | active |
| fid_v2_abd7835347cc4b5578e2 | edge-api.example.invalid | CVE-2023-49083 | platform-sec@secops.example.invalid | P1 | 6.09 | No | active |
| fid_v2_22a69e77ef517398da72 | juice-shop.example.invalid | CVE-2026-87018 | appsec@secops.example.invalid | P1 | 5.78 | No | active |
| fid_v2_4a770b9710b64ef9424d | edge-api.example.invalid | Opengrep Finding: sast.rules.vpp-python-shell-injection | platform-sec@secops.example.invalid | P1 | 5.36 | No | active |
| fid_v2_b626c5cec9e7f835ef0d | edge-api.example.invalid | CVE-2025-27516 | platform-sec@secops.example.invalid | P1 | 5.14 | No | active |
| fid_v2_ac554e8375fb4968f508 | juice-shop.example.invalid | CVE-2026-126346 | appsec@secops.example.invalid | P1 | 4.78 | No | active |
| fid_v2_799c008e5abe5256433f | juice-shop.example.invalid | CVE-2026-101910 | appsec@secops.example.invalid | P1 | 4.53 | No | active |

### 60-day (Attend)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_dd38a945499c3717ff93 | internal-svc.example.invalid | CVE-2023-43804 | core-infra@secops.example.invalid | P2 | 9.68 | No | active |
| fid_v2_92a3d093a1b1286524d1 | edge-api.example.invalid | CVE-2023-26136 | platform-sec@secops.example.invalid | P2 | 7.44 | No | active |
| fid_v2_657ccc3f87a2bc9d3ebd | edge-api.example.invalid | GHSA-9hjg-9r4m-mvj7 medium vulnerability for requests package | platform-sec@secops.example.invalid | P2 | 5.51 | No | active |
| fid_v2_b01bb506ddc4cd9eabc9 | edge-api.example.invalid | CVE-2023-32681 | platform-sec@secops.example.invalid | P2 | 5.22 | No | active |
| fid_v2_e413c5098e6039a668f2 | edge-api.example.invalid | Opengrep Finding: sast.rules.vpp-python-sqli-fstring | platform-sec@secops.example.invalid | P2 | 4.94 | No | active |
| fid_v2_76cadebfc5775f5ebe1c | edge-api.example.invalid | CVE-2024-47081 | platform-sec@secops.example.invalid | P2 | 4.72 | No | active |
| fid_v2_5e6a9e74cdbc2f8563dd | internal-svc.example.invalid | CVE-2026-21441 | core-infra@secops.example.invalid | P2 | 4.69 | No | active |
| fid_v2_001d24615a285e967343 | edge-api.example.invalid | Opengrep Finding: sast.rules.vpp-python-hardcoded-secret | platform-sec@secops.example.invalid | P2 | 4.36 | No | active |
| fid_v2_8a48e286820bc80e6ec8 | internal-svc.example.invalid | CVE-2023-32681 | core-infra@secops.example.invalid | P2 | 3.81 | No | active |
| fid_v2_860a8bb30fe82b2769c4 | internal-svc.example.invalid | CVE-2024-47081 | core-infra@secops.example.invalid | P2 | 3.31 | No | active |
| fid_v2_97151d109dd473d6e62b | internal-svc.example.invalid | CVE-2023-45803 | core-infra@secops.example.invalid | P2 | 2.93 | No | active |
| fid_v2_484195116314bbfd519b | internal-svc.example.invalid | CVE-2024-37891 | core-infra@secops.example.invalid | P2 | 2.75 | No | active |

### Fix on Upgrade (Track)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_6bea85946e95be073d4c | edge-api.example.invalid | CVE-2020-14343 | platform-sec@secops.example.invalid | P3 | 10.00 | No | active |
| fid_v2_f8508291f9ffd9019312 | juice-shop.example.invalid | CVE-2026-106446 | appsec@secops.example.invalid | P3 | 9.36 | No | active |
| fid_v2_ba784abb39c5fc1c6a3c | edge-api.example.invalid | CVE-2020-25659 | platform-sec@secops.example.invalid | P3 | 7.73 | No | active |
| fid_v2_7cfe8fbe7dc7fc840824 | juice-shop.example.invalid | CVE-2022-24785 | appsec@secops.example.invalid | P3 | 7.42 | No | active |
| fid_v2_d1bb07622c003242a03f | juice-shop.example.invalid | CVE-2016-4055 | appsec@secops.example.invalid | P3 | 7.42 | No | active |
| fid_v2_8b32c6f0601fc924fcff | juice-shop.example.invalid | CVE-2015-9235 | appsec@secops.example.invalid | P3 | 7.42 | No | active |
| fid_v2_4faa58f9e8981704bca0 | juice-shop.example.invalid | CVE-2026-90711 | appsec@secops.example.invalid | P3 | 7.32 | No | active |
| fid_v2_23d0e4662e93abeb9c65 | edge-api.example.invalid | CVE-2020-36242 | platform-sec@secops.example.invalid | P3 | 7.09 | No | active |
| fid_v2_5d7808e4b3ef37886170 | juice-shop.example.invalid | CVE-2026-106445 | appsec@secops.example.invalid | P3 | 7.03 | No | active |
| fid_v2_40e35ffc6d3282bde385 | juice-shop.example.invalid | CVE-2019-10744 | appsec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_4a0614b24dcf0476a2b3 | juice-shop.example.invalid | CVE-2023-46233 | appsec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_850191be1dbb0b4e8474 | juice-shop.example.invalid | CVE-2026-71851 | appsec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_c79a159822ef1671a56d | edge-api.example.invalid | CVE-2021-45105 | platform-sec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_d3da1b81e7e81e009637 | edge-api.example.invalid | GHSA-jfh8-c2jp-5v3q critical vulnerability for log4j-core package | platform-sec@secops.example.invalid | P3 | 6.74 | No | active |
| fid_v2_d470d91ea4cee44bd2e3 | juice-shop.example.invalid | CVE-2026-23950 | appsec@secops.example.invalid | P3 | 6.59 | No | active |

---

## Owner-Grouped Remediation Batches

| Owner | Assets | Findings | P1 | P2 | KEVs | Invalidated | Max Op Score |
|-------|--------|----------|----|----|------|-------------|--------------|
| platform-sec@secops.example.invalid | 1 | 120 | 17 | 6 | 3 | 1 | 10.00 |
| appsec@secops.example.invalid | 1 | 97 | 8 | 0 | 0 | 0 | 9.36 |
| core-infra@secops.example.invalid | 1 | 18 | 1 | 6 | 1 | 1 | 10.00 |
| Unassigned / Shadow Assets | 2 | 8 | 1 | 0 | 0 | 0 | 10.00 |

### Owner: platform-sec@secops.example.invalid (120 findings across 1 asset(s))

- **fid_v2_17b3afa558e70329ecba** on edge-api.example.invalid — CVE-2021-44228 (Tier=P1, SLA=3-day + Forensic Triage, Op=10.00, **KEV**)
- **fid_v2_77e0b463926be704de7f** on edge-api.example.invalid — CVE-2024-3094 (Tier=P1, SLA=3-day + Forensic Triage, Op=10.00, **KEV**)
- **fid_v2_e4cc52ca7d88ccb7f58c** on edge-api.example.invalid — CVE-2023-43804 (Tier=P1, SLA=14-day, Op=10.00)
- **fid_v2_e5e1f25822b04c93b736** on edge-api.example.invalid — CVE-2021-33503 (Tier=P1, SLA=3-day + Forensic Triage, Op=10.00, **KEV**)
- **fid_v2_dd96111398997d1449be** on edge-api.example.invalid — CVE-2021-23337 (Tier=P1, SLA=14-day, Op=8.79)
- **fid_v2_97df41c3c6f44cb48ae9** on edge-api.example.invalid — VPP Lab Exposed Spring Actuator Env (Tier=P1, SLA=14-day, Op=8.12)
- **fid_v2_bebd923672ec07e4ef6a** on edge-api.example.invalid — CVE-2024-56201 (Tier=P1, SLA=14-day, Op=7.16)
- **fid_v2_261a248f081f2f59afa5** on edge-api.example.invalid — GHSA-35jh-r3h4-6jhm high vulnerability for lodash package (Tier=P1, SLA=3-day + Forensic Triage, Op=6.86)
- **fid_v2_f2e39257bc777a2144e3** on edge-api.example.invalid — CVE-2024-56326 (Tier=P1, SLA=14-day, Op=6.51)
- **fid_v2_66eb0a40e9acac7f490d** on edge-api.example.invalid — CVE-2021-44832 (Tier=P1, SLA=14-day, Op=6.27)

### Owner: appsec@secops.example.invalid (97 findings across 1 asset(s))

- **fid_v2_4491bf069b68bdede1cc** on juice-shop.example.invalid — Command Injection in marsdb (Tier=P1, SLA=3-day + Forensic Triage, Op=8.35)
- **fid_v2_df3acd0bd0d70d7d3f1a** on juice-shop.example.invalid — CVE-2021-23337 (Tier=P1, SLA=14-day, Op=6.74)
- **fid_v2_22a69e77ef517398da72** on juice-shop.example.invalid — CVE-2026-87018 (Tier=P1, SLA=14-day, Op=5.78)
- **fid_v2_ac554e8375fb4968f508** on juice-shop.example.invalid — CVE-2026-126346 (Tier=P1, SLA=14-day, Op=4.78)
- **fid_v2_799c008e5abe5256433f** on juice-shop.example.invalid — CVE-2026-101910 (Tier=P1, SLA=14-day, Op=4.53)
- **fid_v2_686d3eac01f9aecd7d8b** on juice-shop.example.invalid — CVE-2024-21501 (Tier=P1, SLA=14-day, Op=4.41)
- **fid_v2_1163f19fb310316c0b40** on juice-shop.example.invalid — CVE-2026-16728 (Tier=P1, SLA=14-day, Op=4.09)
- **fid_v2_d2421e6d30fb1ae18dfb** on juice-shop.example.invalid — CVE-2026-18540 (Tier=P1, SLA=14-day, Op=3.41)
- **fid_v2_f8508291f9ffd9019312** on juice-shop.example.invalid — CVE-2026-106446 (Tier=P3, SLA=Fix on Upgrade, Op=9.36)
- **fid_v2_7cfe8fbe7dc7fc840824** on juice-shop.example.invalid — CVE-2022-24785 (Tier=P3, SLA=Fix on Upgrade, Op=7.42)

### Owner: core-infra@secops.example.invalid (18 findings across 1 asset(s))

- **fid_v2_1e518f499e9792b2612c** on internal-svc.example.invalid — CVE-2021-33503 (Tier=P1, SLA=14-day, Op=10.00, **KEV**)
- **fid_v2_dd38a945499c3717ff93** on internal-svc.example.invalid — CVE-2023-43804 (Tier=P2, SLA=60-day, Op=9.68)
- **fid_v2_5e6a9e74cdbc2f8563dd** on internal-svc.example.invalid — CVE-2026-21441 (Tier=P2, SLA=60-day, Op=4.69)
- **fid_v2_8a48e286820bc80e6ec8** on internal-svc.example.invalid — CVE-2023-32681 (Tier=P2, SLA=60-day, Op=3.81)
- **fid_v2_860a8bb30fe82b2769c4** on internal-svc.example.invalid — CVE-2024-47081 (Tier=P2, SLA=60-day, Op=3.31)
- **fid_v2_97151d109dd473d6e62b** on internal-svc.example.invalid — CVE-2023-45803 (Tier=P2, SLA=60-day, Op=2.93)
- **fid_v2_484195116314bbfd519b** on internal-svc.example.invalid — CVE-2024-37891 (Tier=P2, SLA=60-day, Op=2.75)
- **fid_v2_6424b74dc34b742a2dc4** on internal-svc.example.invalid — CVE-2026-97687 (Tier=P3, SLA=Fix on Upgrade, Op=5.00)
- **fid_v2_7f8a08c1093cd4ac126f** on internal-svc.example.invalid — CVE-2025-66471 (Tier=P3, SLA=Fix on Upgrade, Op=5.00)
- **fid_v2_9efa7d127a3f53130ad0** on internal-svc.example.invalid — CVE-2026-97689 (Tier=P3, SLA=Fix on Upgrade, Op=5.00)

### Owner: Unassigned / Shadow Assets (8 findings across 2 asset(s))

- **fid_v2_ebd76ca15cd8a090e43a** on shadow-rogue.example.invalid — VPP Lab Shadow Rogue Unauthenticated Admin Console (Tier=P1, SLA=3-day + Forensic Triage, Op=10.00)
- **fid_v2_a222266ffbe8c0ba15d0** on shadow-rogue.example.invalid — CVE-2003-1567 (Tier=P3, SLA=Fix on Upgrade, Op=6.36)
- **fid_v2_1b9131e30324b666bf79** on shadow-rogue.example.invalid — CVE-2008-0149 (Tier=P3, SLA=Fix on Upgrade, Op=5.80)
- **fid_v2_5d5999183ce29be4e280** on shadow-rogue.example.invalid — EasyPHP Webserver &lt;= 12.1 Multiple Vulnerabilities (HTTP) - Active Check (Tier=P3, SLA=Fix on Upgrade, Op=4.78)
- **fid_v2_1907ca2bb211fb15beba** on shadow-rogue.example.invalid — TCP Timestamps Information Disclosure (Tier=P4, SLA=Fix on Upgrade, Op=3.24)
- **fid_v2_831dc450da1fcf938631** on dvwa.example.invalid — TCP Timestamps Information Disclosure (Tier=P4, SLA=Fix on Upgrade, Op=3.24)
- **fid_v2_aee0bc3c0d40a4ea587e** on shadow-rogue.example.invalid — CVE-1999-0524 (Tier=P4, SLA=Fix on Upgrade, Op=2.26)
- **fid_v2_c7ff3322fc133ec48e1e** on dvwa.example.invalid — CVE-1999-0524 (Tier=P4, SLA=Fix on Upgrade, Op=2.26)

---

## Top Remediation Actions ("Minimum Patch Sets")

| Rank | Action ID | Type | Title | Target Key | Findings | Assets | KEV | P1 | Pre-KEV | Risk Reduced | Cum. Share |
|------|-----------|------|-------|------------|----------|--------|-----|----|---------|--------------|------------|
| 1 | rem_6669fca5a4b5 | rebuild_image | Rebuild and redeploy image app/edge-api | app/edge-api | 117 | 1 | 3 | 16 | 1 | 610.92 | 48.8% |
| 2 | rem_93e0e7f60740 | rebuild_image | Rebuild and redeploy image app/internal-svc | app/internal-svc | 18 | 1 | 1 | 1 | 1 | 76.48 | 54.9% |
| 3 | rem_8b17be4b4d76 | rebuild_image | Rebuild and redeploy image app/juice-shop | app/juice-shop | 97 | 1 | 0 | 8 | 0 | 511.85 | 95.8% |
| 4 | rem_8aa55a6f73ef | fix_code_location | Fix CWE-306 in http://198.51.100.99:8888/admin/console | http://198.51.100.99:8888/admin/console\|CWE-306 | 1 | 1 | 0 | 1 | 0 | 10.00 | 96.6% |
| 5 | rem_eed00286729f | fix_code_location | Fix CWE-78 in app/edge-api/vuln_handlers.py | app/edge-api/vuln_handlers.py\|CWE-78 | 1 | 1 | 0 | 1 | 0 | 5.36 | 97.0% |
| 6 | rem_a2f918d0c718 | fix_code_location | Fix CWE-89 in app/edge-api/vuln_handlers.py | app/edge-api/vuln_handlers.py\|CWE-89 | 1 | 1 | 0 | 0 | 0 | 4.94 | 97.4% |
| 7 | rem_32fa37ff8bcd | fix_code_location | Fix CWE-798 in app/edge-api/vuln_handlers.py | app/edge-api/vuln_handlers.py\|CWE-798 | 1 | 1 | 0 | 0 | 0 | 4.36 | 97.8% |
| 8 | rem_f204d704a3d1 | remediate_service | Remediate tcp/8888: Disable the TRACE and TRACK methods in your web server configuration. Please ... | aid_v2_f5abd38bc2af20a821c8\|8888\|tcp\|disable the trace and track methods in your web server configuration. pl#92b80d54 | 1 | 1 | 0 | 0 | 0 | 6.36 | 98.3% |
| 9 | rem_6a6ac4d6582b | remediate_service | Remediate tcp/8888: Delete the listed files or restrict access to them. | aid_v2_f5abd38bc2af20a821c8\|8888\|tcp\|delete the listed files or restrict access to them | 1 | 1 | 0 | 0 | 0 | 5.80 | 98.7% |
| 10 | rem_a1e45ad3d789 | remediate_service | Remediate tcp/8888: No known solution was made available for at least one year since the disclosu... | aid_v2_f5abd38bc2af20a821c8\|8888\|tcp\|no known solution was made available for at least one year since the dis#718288dc | 1 | 1 | 0 | 0 | 0 | 4.78 | 99.1% |
| 11 | rem_49927ba20053 | remediate_service | Remediate service: To disable TCP timestamps on linux add the line 'net.ipv4.tcp_timestamps = 0'... | aid_v2_0759cdd5ddad327131ec\|0\|tcp\|to disable tcp timestamps on linux add the line 'net.ipv4.tcp_timestamps#3285edcd | 1 | 1 | 0 | 0 | 0 | 3.24 | 99.4% |
| 12 | rem_1269a4a3ceaf | remediate_service | Remediate service: To disable TCP timestamps on linux add the line 'net.ipv4.tcp_timestamps = 0'... | aid_v2_f5abd38bc2af20a821c8\|0\|tcp\|to disable tcp timestamps on linux add the line 'net.ipv4.tcp_timestamps#3285edcd | 1 | 1 | 0 | 0 | 0 | 3.24 | 99.6% |
| 13 | rem_896ed50ea034 | remediate_service | Remediate service: Various mitigations are possible: - Disable the support for ICMP timestamp on... | aid_v2_f5abd38bc2af20a821c8\|0\|icmp\|various mitigations are possible: - disable the support for icmp timesta#65a301f3 | 1 | 1 | 0 | 0 | 0 | 2.26 | 99.8% |
| 14 | rem_2e1276781a0f | remediate_service | Remediate service: Various mitigations are possible: - Disable the support for ICMP timestamp on... | aid_v2_0759cdd5ddad327131ec\|0\|icmp\|various mitigations are possible: - disable the support for icmp timesta#65a301f3 | 1 | 1 | 0 | 0 | 0 | 2.26 | 100.0% |

---

## Pre-KEV Breakouts

| Finding ID | Asset | CVE | Tier | Op Score | Pre-KEV Score | EPSS (7d / 30d / Slope) | Reasons |
|------------|-------|-----|------|----------|---------------|-------------------------|---------|
| fid_v2_e4cc52ca7d88ccb7f58c | edge-api.example.invalid | CVE-2023-43804 | P1 | 10.00 | 0.95 | 0.560 / 0.605 / 0.138 | velocity_surge (positive, contrib=+1.944); verified_exploit=True (positive, contrib=+1.499); high_epss (positive, contrib=+1.298); epss_percentile=0.9850 (positive, contrib=+0.784); cvss_score=9.1 (positive, contrib=+0.502) |
| fid_v2_dd38a945499c3717ff93 | internal-svc.example.invalid | CVE-2023-43804 | P2 | 9.68 | 0.95 | 0.560 / 0.605 / 0.138 | velocity_surge (positive, contrib=+1.944); verified_exploit=True (positive, contrib=+1.499); high_epss (positive, contrib=+1.298); epss_percentile=0.9850 (positive, contrib=+0.784); cvss_score=9.1 (positive, contrib=+0.502) |

---

## ACI@3.0 ML Feature Attributions

| Finding ID | Asset | Model | ML Conf | ML Capabilities | Feature Attributions |
|------------|-------|-------|---------|-----------------|----------------------|
| fid_v2_666a632c04f057e92e4e | juice-shop.example.invalid | aci_v3_core | 0.98 | initial_access (0.98), remote_execution (0.39), auth_bypass (0.06), negated_false_positive (0.05), ssrf (0.02), deserialization (0.02), privilege_escalation (0.01), sql_injection (0.01), command_execution (0.01) | unauthenticated (+1.394); request (+0.947); code (+0.920); default (+0.801); in (+0.702) |
| fid_v2_66eb0a40e9acac7f490d | edge-api.example.invalid | aci_v3_core | 0.97 | initial_access (0.97), remote_execution (0.95), command_execution (0.03), deserialization (0.03), sql_injection (0.02), auth_bypass (0.02), privilege_escalation (0.01), ssrf (0.01), negated_false_positive (0.01) | rce (+1.310); bg:code_execution (+0.920); bg:remote_code (+0.920); code (+0.920); execution (+0.848) |
| fid_v2_0d2b9c39846cabef9834 | juice-shop.example.invalid | aci_v3_core | 0.97 | initial_access (0.97), remote_execution (0.25), auth_bypass (0.04), negated_false_positive (0.04), ssrf (0.03), deserialization (0.02), sql_injection (0.02), privilege_escalation (0.01), command_execution (0.01) | unauthenticated (+1.394); request (+0.947); code (+0.920); default (+0.801); in (+0.702) |
| fid_v2_4a770b9710b64ef9424d | edge-api.example.invalid | aci_v3_core | 0.96 | command_execution (0.96), remote_execution (0.62), initial_access (0.13), sql_injection (0.02), auth_bypass (0.02), negated_false_positive (0.02), deserialization (0.02), privilege_escalation (0.02), ssrf (0.01) | command (+1.486); execution (+1.208); bg:command_injection (+0.989); bg:command_execution (+0.822); injection (+0.743) |
| fid_v2_211b2dddca6a0205a6a4 | juice-shop.example.invalid | aci_v3_core | 0.93 | initial_access (0.93), auth_bypass (0.31), ssrf (0.05), remote_execution (0.04), sql_injection (0.03), negated_false_positive (0.03), deserialization (0.02), privilege_escalation (0.02), command_execution (0.01) | bypass (+1.245); request (+0.947); default (+0.801); in (+0.702); to (+0.278) |
| fid_v2_030c742ab92e1ba16104 | juice-shop.example.invalid | aci_v3_core | 0.92 | initial_access (0.92), negated_false_positive (0.36), auth_bypass (0.13), remote_execution (0.05), ssrf (0.02), privilege_escalation (0.01), deserialization (0.01), command_execution (0.01), sql_injection (0.01) | unauthenticated (+1.394); bypass (+1.245); request (+0.947); default (+0.801); in (+0.702) |
| fid_v2_6bea85946e95be073d4c | edge-api.example.invalid | aci_v3_core | 0.89 | initial_access (0.89), remote_execution (0.65), command_execution (0.05), deserialization (0.04), negated_false_positive (0.03), auth_bypass (0.02), privilege_escalation (0.02), sql_injection (0.02), ssrf (0.02) | bg:code_execution (+0.920); code (+0.920); execution (+0.848); in (+0.702); arbitrary (+0.421) |
| fid_v2_c29ab26a08e371bff7e1 | juice-shop.example.invalid | aci_v3_core | 0.88 | initial_access (0.88), remote_execution (0.38), negated_false_positive (0.05), ssrf (0.04), auth_bypass (0.03), sql_injection (0.03), privilege_escalation (0.02), deserialization (0.02), command_execution (0.01) | unauthenticated (+1.394); request (+0.947); in (+0.702); remote (+0.642); to (+0.278) |
| fid_v2_3b21435458bfba5c4a09 | juice-shop.example.invalid | aci_v3_core | 0.85 | initial_access (0.85), auth_bypass (0.21), ssrf (0.04), remote_execution (0.04), sql_injection (0.03), negated_false_positive (0.03), deserialization (0.02), privilege_escalation (0.02), command_execution (0.01) | bypass (+1.245); request (+0.947); in (+0.702); credential (+0.379); to (+0.278) |
| fid_v2_4faa58f9e8981704bca0 | juice-shop.example.invalid | aci_v3_core | 0.85 | initial_access (0.85), remote_execution (0.23), auth_bypass (0.04), ssrf (0.04), sql_injection (0.02), negated_false_positive (0.02), deserialization (0.02), privilege_escalation (0.02), command_execution (0.02) | unauthenticated (+1.394); request (+0.947); in (+0.702); version (-0.454); access (+0.294) |
| fid_v2_4e5c18cdebfbe5acbd1f | juice-shop.example.invalid | aci_v3_core | 0.83 | initial_access (0.83), remote_execution (0.51), ssrf (0.04), negated_false_positive (0.03), deserialization (0.03), sql_injection (0.03), auth_bypass (0.03), privilege_escalation (0.02), command_execution (0.02) | unauthenticated (+1.394); request (+0.947); remote (+0.819); version (-0.454); enables (+0.421) |
| fid_v2_2844b0865f49133fbcb8 | edge-api.example.invalid | aci_v3_core | 0.80 | initial_access (0.80), remote_execution (0.35), sql_injection (0.14), auth_bypass (0.14), command_execution (0.06), deserialization (0.03), negated_false_positive (0.02), privilege_escalation (0.02), ssrf (0.02) | bypass (+1.245); code (+0.920); injection (-0.871); in (+0.702); input (+0.421) |
| fid_v2_8b32c6f0601fc924fcff | juice-shop.example.invalid | aci_v3_core | 0.75 | initial_access (0.75), auth_bypass (0.24), negated_false_positive (0.06), remote_execution (0.05), sql_injection (0.04), deserialization (0.03), ssrf (0.03), privilege_escalation (0.03), command_execution (0.02) | bypass (+1.245); in (+0.702); to (+0.278); is (-0.229); verification (+0.136) |
| fid_v2_c55b3bc3118a9a0afb33 | juice-shop.example.invalid | aci_v3_core | 0.73 | initial_access (0.73), remote_execution (0.27), sql_injection (0.04), negated_false_positive (0.04), auth_bypass (0.04), ssrf (0.03), deserialization (0.03), command_execution (0.02), privilege_escalation (0.02) | unauthenticated (+1.394); in (+0.702); triggers (+0.296); to (+0.278); service (-0.250) |
| fid_v2_ebd76ca15cd8a090e43a | shadow-rogue.example.invalid | aci_v3_core | 0.73 | initial_access (0.73), remote_execution (0.67), command_execution (0.10), auth_bypass (0.06), negated_false_positive (0.05), deserialization (0.03), privilege_escalation (0.02), sql_injection (0.02), ssrf (0.01) | unauthenticated (+1.394); execution (+0.848); shell (+0.421); admin (+0.297); tag:panel (+0.125) |
| fid_v2_405228bdd1eacbb065be | juice-shop.example.invalid | aci_v3_core | 0.72 | initial_access (0.72), auth_bypass (0.17), remote_execution (0.08), negated_false_positive (0.06), sql_injection (0.04), deserialization (0.02), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | bypass (+1.245); in (+0.702); handler (+0.421); to (+0.278); is (-0.229) |
| fid_v2_993a7bfee6603b30a19b | juice-shop.example.invalid | aci_v3_core | 0.72 | initial_access (0.72), auth_bypass (0.37), negated_false_positive (0.06), sql_injection (0.04), remote_execution (0.03), deserialization (0.02), ssrf (0.02), privilege_escalation (0.02), command_execution (0.02) | bypass (+1.245); default (+0.801); in (+0.702); version (-0.454); to (+0.278) |
| fid_v2_b9da67f725c3ebe7828c | juice-shop.example.invalid | aci_v3_core | 0.71 | initial_access (0.71), remote_execution (0.49), sql_injection (0.09), ssrf (0.04), negated_false_positive (0.03), command_execution (0.03), auth_bypass (0.02), deserialization (0.02), privilege_escalation (0.02) | unauthenticated (+1.394); request (+0.947); injection (-0.871); in (+0.702); remote (+0.642) |
| fid_v2_dfcdf3459c65a0ca1739 | edge-api.example.invalid | aci_v3_core | 0.69 | initial_access (0.69), remote_execution (0.20), auth_bypass (0.05), sql_injection (0.05), deserialization (0.04), negated_false_positive (0.04), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | code (+0.920); in (+0.702); access (+0.294); to (+0.278); is (-0.229) |
| fid_v2_b626c5cec9e7f835ef0d | edge-api.example.invalid | aci_v3_core | 0.69 | initial_access (0.69), remote_execution (0.30), sql_injection (0.04), deserialization (0.04), auth_bypass (0.04), negated_false_positive (0.04), privilege_escalation (0.02), command_execution (0.02), ssrf (0.02) | code (+0.920); in (+0.702); to (+0.278); is (-0.229); untrusted (+0.170) |
| fid_v2_e413c5098e6039a668f2 | edge-api.example.invalid | aci_v3_core | 0.69 | sql_injection (0.69), remote_execution (0.09), negated_false_positive (0.05), command_execution (0.05), auth_bypass (0.04), initial_access (0.04), deserialization (0.03), privilege_escalation (0.02), ssrf (0.01) | bg:sql_injection (+1.444); sql (+1.444); injection (+1.167); with (-0.027) |
| fid_v2_b4a3866b9abfc4d94ac0 | juice-shop.example.invalid | aci_v3_core | 0.67 | initial_access (0.67), auth_bypass (0.15), remote_execution (0.12), negated_false_positive (0.08), sql_injection (0.03), privilege_escalation (0.03), command_execution (0.03), deserialization (0.02), ssrf (0.02) | bypass (+1.245); in (+0.702); false (-0.432); unsanitized (+0.421); to (+0.278) |
| fid_v2_d3da1b81e7e81e009637 | edge-api.example.invalid | aci_v3_core | 0.67 | remote_execution (0.67), initial_access (0.67), sql_injection (0.14), command_execution (0.04), deserialization (0.03), auth_bypass (0.03), privilege_escalation (0.02), negated_false_positive (0.02), ssrf (0.01) | bg:remote_code (+0.920); code (+0.920); injection (-0.871); remote (+0.819); in (+0.702) |
| fid_v2_bebd923672ec07e4ef6a | edge-api.example.invalid | aci_v3_core | 0.66 | initial_access (0.66), remote_execution (0.31), sql_injection (0.05), deserialization (0.04), negated_false_positive (0.04), auth_bypass (0.04), privilege_escalation (0.03), command_execution (0.02), ssrf (0.02) | code (+0.920); in (+0.702); to (+0.278); is (-0.229); untrusted (+0.170) |
| fid_v2_5fc25e2249b65dac5a33 | juice-shop.example.invalid | aci_v3_core | 0.66 | initial_access (0.66), auth_bypass (0.18), remote_execution (0.10), sql_injection (0.04), command_execution (0.03), privilege_escalation (0.02), deserialization (0.02), ssrf (0.02), negated_false_positive (0.02) | bypass (+1.245); in (+0.702); version (-0.454); to (+0.278); arbitrary (+0.142) |
| fid_v2_4088e01ed53196f02c4c | juice-shop.example.invalid | aci_v3_core | 0.66 | initial_access (0.66), remote_execution (0.14), auth_bypass (0.13), sql_injection (0.04), negated_false_positive (0.03), deserialization (0.03), command_execution (0.03), privilege_escalation (0.03), ssrf (0.02) | default (+0.801); in (+0.702); access (+0.294); to (+0.278); is (-0.229) |
| fid_v2_001d24615a285e967343 | edge-api.example.invalid | aci_v3_core | 0.65 | initial_access (0.65), remote_execution (0.25), auth_bypass (0.08), negated_false_positive (0.04), deserialization (0.04), sql_injection (0.04), privilege_escalation (0.03), command_execution (0.02), ssrf (0.02) | code (+0.920); in (+0.702); hardcoded (+0.125); tag:cwe-798 (+0.125); detected (+0.000) |
| fid_v2_f2e39257bc777a2144e3 | edge-api.example.invalid | aci_v3_core | 0.65 | initial_access (0.65), remote_execution (0.29), sql_injection (0.04), deserialization (0.04), negated_false_positive (0.04), auth_bypass (0.03), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | code (+0.920); in (+0.702); to (+0.278); is (-0.229); untrusted (+0.170) |
| fid_v2_1f5e60091713ea768e35 | juice-shop.example.invalid | aci_v3_core | 0.63 | initial_access (0.63), auth_bypass (0.09), negated_false_positive (0.09), ssrf (0.05), remote_execution (0.04), sql_injection (0.03), privilege_escalation (0.02), deserialization (0.02), command_execution (0.01) | request (+0.947); default (+0.801); in (+0.702); false (-0.432); to (+0.278) |
| fid_v2_4491bf069b68bdede1cc | juice-shop.example.invalid | aci_v3_core | 0.63 | remote_execution (0.63), command_execution (0.35), initial_access (0.19), sql_injection (0.11), negated_false_positive (0.02), deserialization (0.02), privilege_escalation (0.02), auth_bypass (0.02), ssrf (0.02) | bg:command_injection (+0.989); injection (+0.513); arbitrary (+0.421); command (+0.382); unsanitized (+0.248) |
| fid_v2_1a3b2dedd8dad6f330fd | juice-shop.example.invalid | aci_v3_core | 0.61 | initial_access (0.61), remote_execution (0.29), negated_false_positive (0.03), auth_bypass (0.03), sql_injection (0.03), deserialization (0.02), privilege_escalation (0.02), ssrf (0.01), command_execution (0.01) | unauthenticated (+1.394); in (+0.702); remote (+0.642); server (-0.554); to (+0.278) |
| fid_v2_ab561f1e01af01c43d83 | edge-api.example.invalid | aci_v3_core | 0.61 | initial_access (0.61), remote_execution (0.24), ssrf (0.05), deserialization (0.04), sql_injection (0.04), auth_bypass (0.04), negated_false_positive (0.04), privilege_escalation (0.03), command_execution (0.02) | request (+0.947); remote (+0.642); to (+0.278); information (-0.165); host (-0.064) |
| fid_v2_68b61e0bd732ace7b979 | juice-shop.example.invalid | aci_v3_core | 0.61 | initial_access (0.61), remote_execution (0.24), ssrf (0.05), deserialization (0.04), sql_injection (0.04), auth_bypass (0.04), negated_false_positive (0.04), privilege_escalation (0.03), command_execution (0.02) | request (+0.947); remote (+0.642); to (+0.278); information (-0.165); host (-0.064) |
| fid_v2_aee0bc3c0d40a4ea587e | shadow-rogue.example.invalid | aci_v3_core | 0.61 | initial_access (0.61), remote_execution (0.24), ssrf (0.05), deserialization (0.04), sql_injection (0.04), auth_bypass (0.04), negated_false_positive (0.04), privilege_escalation (0.03), command_execution (0.02) | request (+0.947); remote (+0.642); to (+0.278); information (-0.165); host (-0.064) |
| fid_v2_c7ff3322fc133ec48e1e | dvwa.example.invalid | aci_v3_core | 0.61 | initial_access (0.61), remote_execution (0.24), ssrf (0.05), deserialization (0.04), sql_injection (0.04), auth_bypass (0.04), negated_false_positive (0.04), privilege_escalation (0.03), command_execution (0.02) | request (+0.947); remote (+0.642); to (+0.278); information (-0.165); host (-0.064) |
| fid_v2_b93618a9485fc528253b | internal-svc.example.invalid | aci_v3_core | 0.61 | initial_access (0.61), remote_execution (0.24), ssrf (0.05), deserialization (0.04), sql_injection (0.04), auth_bypass (0.04), negated_false_positive (0.04), privilege_escalation (0.03), command_execution (0.02) | request (+0.947); remote (+0.642); to (+0.278); information (-0.165); host (-0.064) |
| fid_v2_f0aa53d5f943db07c285 | juice-shop.example.invalid | aci_v3_core | 0.60 | initial_access (0.60), auth_bypass (0.17), negated_false_positive (0.11), remote_execution (0.05), sql_injection (0.03), deserialization (0.03), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | bypass (+1.245); in (+0.702); access (+0.294); to (+0.278); not (-0.269) |
| fid_v2_dd96111398997d1449be | edge-api.example.invalid | aci_v3_core | 0.60 | remote_execution (0.60), command_execution (0.41), sql_injection (0.08), initial_access (0.05), negated_false_positive (0.03), deserialization (0.03), auth_bypass (0.03), privilege_escalation (0.03), ssrf (0.02) | bg:command_injection (+0.989); injection (+0.513); command (+0.382); to (-0.221); bg:via_template (+0.173) |
| fid_v2_47f14d3d915810dd3649 | juice-shop.example.invalid | aci_v3_core | 0.60 | initial_access (0.60), remote_execution (0.37), sql_injection (0.03), negated_false_positive (0.03), deserialization (0.02), auth_bypass (0.02), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | unauthenticated (+1.394); in (+0.702); remote (+0.642); server (-0.554); to (+0.278) |
| fid_v2_df3acd0bd0d70d7d3f1a | juice-shop.example.invalid | aci_v3_core | 0.59 | remote_execution (0.59), command_execution (0.41), sql_injection (0.08), initial_access (0.06), negated_false_positive (0.03), deserialization (0.03), auth_bypass (0.03), privilege_escalation (0.03), ssrf (0.02) | bg:command_injection (+0.989); injection (+0.513); command (+0.382); to (-0.221); bg:via_template (+0.173) |
| fid_v2_2c0f801d14c03d9b15b0 | juice-shop.example.invalid | aci_v3_core | 0.59 | initial_access (0.59), auth_bypass (0.23), negated_false_positive (0.09), remote_execution (0.06), deserialization (0.04), sql_injection (0.03), privilege_escalation (0.03), ssrf (0.02), command_execution (0.02) | bypass (+1.245); to (+0.278); is (-0.229); verification (+0.136); with (+0.125) |
| fid_v2_ba784abb39c5fc1c6a3c | edge-api.example.invalid | aci_v3_core | 0.59 | initial_access (0.59), remote_execution (0.26), sql_injection (0.06), auth_bypass (0.05), deserialization (0.05), negated_false_positive (0.04), ssrf (0.03), privilege_escalation (0.03), command_execution (0.03) | in (+0.702); remote (+0.642); to (+0.278); fixed (-0.014) |
| fid_v2_9898927e518e9b7d1f80 | juice-shop.example.invalid | aci_v3_core | 0.58 | initial_access (0.58), auth_bypass (0.23), negated_false_positive (0.09), remote_execution (0.06), deserialization (0.04), sql_injection (0.03), privilege_escalation (0.03), ssrf (0.02), command_execution (0.02) | bypass (+1.245); to (+0.278); is (-0.229); verification (+0.136); with (+0.125) |
| fid_v2_d34ebb82b5e0061afa1f | juice-shop.example.invalid | aci_v3_core | 0.58 | initial_access (0.58), auth_bypass (0.14), negated_false_positive (0.06), remote_execution (0.05), sql_injection (0.03), deserialization (0.02), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | bypass (+1.245); in (+0.702); to (+0.278); is (-0.229); via (-0.137) |
| fid_v2_833f66c10123dc7dcbba | edge-api.example.invalid | aci_v3_core | 0.56 | initial_access (0.56), remote_execution (0.38), command_execution (0.07), deserialization (0.04), auth_bypass (0.03), sql_injection (0.03), ssrf (0.02), privilege_escalation (0.02), negated_false_positive (0.02) | in (+0.702); remote (+0.642); version (-0.454); to (+0.278); bg:to_remote (+0.170) |
| fid_v2_fdd38c72a34107454ff3 | juice-shop.example.invalid | aci_v3_core | 0.55 | initial_access (0.55), remote_execution (0.13), negated_false_positive (0.08), deserialization (0.04), sql_injection (0.03), auth_bypass (0.03), ssrf (0.03), privilege_escalation (0.02), command_execution (0.01) | code (+0.920); in (+0.702); version (-0.454); input (+0.421); to (+0.278) |
| fid_v2_c62d671fef819e9156a5 | juice-shop.example.invalid | aci_v3_core | 0.55 | initial_access (0.55), remote_execution (0.19), negated_false_positive (0.05), deserialization (0.03), sql_injection (0.03), auth_bypass (0.03), ssrf (0.02), privilege_escalation (0.02), command_execution (0.02) | in (+0.702); remote (+0.642); input (+0.421); to (+0.278); service (-0.250) |
| fid_v2_24187d1b0ca7a51d19ed | edge-api.example.invalid | aci_v3_core | 0.53 | initial_access (0.53), auth_bypass (0.16), sql_injection (0.12), remote_execution (0.05), deserialization (0.04), ssrf (0.03), privilege_escalation (0.02), negated_false_positive (0.02), command_execution (0.02) | bypass (+1.245); in (+0.702); version (-0.454); to (+0.278); leads (-0.213) |
| fid_v2_f0121c6bb37b040da49a | edge-api.example.invalid | aci_v3_core | 0.53 | initial_access (0.53), auth_bypass (0.18), negated_false_positive (0.07), privilege_escalation (0.05), deserialization (0.03), sql_injection (0.02), ssrf (0.02), remote_execution (0.02), command_execution (0.01) | bypass (+1.245); in (+0.702); version (-0.454); local (-0.347); access (+0.294) |
| fid_v2_f732a7eb0f45e477b76c | internal-svc.example.invalid | aci_v3_core | 0.53 | initial_access (0.53), auth_bypass (0.18), negated_false_positive (0.07), privilege_escalation (0.05), deserialization (0.03), sql_injection (0.02), ssrf (0.02), remote_execution (0.02), command_execution (0.01) | bypass (+1.245); in (+0.702); version (-0.454); local (-0.347); access (+0.294) |

---

## Top Quick-Win Fixes

| # | CVE / Finding Root Cause | Findings | Assets Affected | KEV | Priority / SLA | Max Op Score | Recommended Fix |
|---|--------------------------|----------|-----------------|-----|----------------|--------------|-----------------|
| 1 | CVE-2021-33503 — python-urllib3: ReDoS in the parsing of authority part of URL | 2 | 2 | Yes | P1 / 14-day | 10.00 | Vulnerability CVE-2021-33503 Severity: HIGH Package: urllib3 Fixed Version: 1.26.5 Link: \[CVE-2021-33503\](https://avd.aquasec.com/nvd/cve-2021-33503) An issue was discovered in urllib3 before 1.26.5. When provided with a URL containing many @ characters in the authority component, the authority regular expression exhibits catastrophic backtracking, causing a denial of service if a URL were passed as a parameter or redirected to via an HTTP redirect. |
| 2 | CVE-2021-44228 — VPP Lab Edge Log4j2 JNDI Marker (CVE-2021-44228) | 1 | 1 | Yes | P1 / 3-day + Forensic Triage | 10.00 | Vulnerability CVE-2021-44228 Severity: CRITICAL Package: org.apache.logging.log4j:log4j-core Fixed Version: 2.15.0, 2.3.1, 2.12.2 Link: \[CVE-2021-44228\](https://avd.aquasec.com/nvd/cve-2021-44228) Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. From log4j 2.15.0, this behavior has been disabled by default. From version 2.16.0 (along with 2.12.2, 2.12.3, and 2.3.1), this functionality has been completely removed. Note that this vulnerability is specific to log4j-core and does not affect log4net, log4cxx, or other Apache Logging Services projects. |
| 3 | CVE-2024-3094 — VPP Lab Wave 2 Legacy XZ Stream Probe (CVE-2024-3094) | 1 | 1 | Yes | P1 / 3-day + Forensic Triage | 10.00 | Apply vendor patch / mitigate exposure |
| 4 | TCP Timestamps Information Disclosure — TCP Timestamps Information Disclosure | 5 | 5 | No | P4 / Fix on Upgrade | 3.24 | To disable TCP timestamps on linux add the line 'net.ipv4.tcp_timestamps = 0' to sysctl.conf. Execute 'sysctl -p' to apply the settings at runtime. To disable TCP timestamps on Windows execute 'netsh int tcp set global timestamps=disabled' Starting with Windows Server 2008 and Vista, the timestamp can not be completely disabled. The default behavior of the TCP/IP stack on this Systems is to not use the Timestamp options when initiating TCP connections, but use them if the TCP peer that is initiating communication includes them in their synchronize (SYN) segment. See the references for more information. |
| 5 | CVE-1999-0524 — ICMP Timestamp Reply Information Disclosure | 5 | 5 | No | P4 / Fix on Upgrade | 2.89 | Various mitigations are possible: - Disable the support for ICMP timestamp on the remote host completely - Protect the remote host by a firewall, and block ICMP packets passing through the firewall in either direction (either completely or only for untrusted networks) |
| 6 | CVE-2023-43804 — python-urllib3: Cookie request header isn't stripped during cross-origin redirects | 2 | 2 | No | P1 / 14-day | 10.00 | Vulnerability CVE-2023-43804 Severity: HIGH Package: urllib3 Fixed Version: 2.0.6, 1.26.17 Link: \[CVE-2023-43804\](https://avd.aquasec.com/nvd/cve-2023-43804) urllib3 is a user-friendly HTTP client library for Python. urllib3 doesn't treat the \`Cookie\` HTTP header special or provide any helpers for managing cookies over HTTP, that is the responsibility of the user. However, it is possible for a user to specify a \`Cookie\` header and unknowingly leak information via HTTP redirects to a different origin if that user doesn't disable redirects explicitly. This issue has been patched in urllib3 version 1.26.17 or 2.0.5. |
| 7 | CVE-2021-23337 — nodejs-lodash: command injection via template | 2 | 2 | No | P1 / 14-day | 8.79 | Vulnerability CVE-2021-23337 Severity: HIGH Package: lodash Fixed Version: 4.17.21 Link: \[CVE-2021-23337\](https://avd.aquasec.com/nvd/cve-2021-23337) Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function. |
| 8 | CVE-2025-66418 — urllib3: urllib3: Unbounded decompression chain leads to resource exhaustion | 2 | 2 | No | P3 / Fix on Upgrade | 6.41 | Vulnerability CVE-2025-66418 Severity: HIGH Package: urllib3 Fixed Version: 2.6.0 Link: \[CVE-2025-66418\](https://avd.aquasec.com/nvd/cve-2025-66418) urllib3 is a user-friendly HTTP client library for Python. Starting in version 1.24 and prior to 2.6.0, the number of links in the decompression chain was unbounded allowing a malicious server to insert a virtually unlimited number of compression steps leading to high CPU usage and massive memory allocation for the decompressed data. This vulnerability is fixed in 2.6.0. |
| 9 | CVE-2025-66471 — urllib3: urllib3 Streaming API improperly handles highly compressed data | 2 | 2 | No | P3 / Fix on Upgrade | 6.41 | Vulnerability CVE-2025-66471 Severity: HIGH Package: urllib3 Fixed Version: 2.6.0 Link: \[CVE-2025-66471\](https://avd.aquasec.com/nvd/cve-2025-66471) urllib3 is a user-friendly HTTP client library for Python. Starting in version 1.0 and prior to 2.6.0, the Streaming API improperly handles highly compressed data. urllib3's streaming API is designed for the efficient handling of large HTTP responses by reading the content in chunks, rather than loading the entire response body into memory at once. When streaming a compressed response, urllib3 can perform decoding or decompression based on the HTTP Content-Encoding header (e.g., gzip, deflate, br, or zstd). The library must read compressed data from the network and decompress it until the requested chunk size is met. Any resulting decompressed data that exceeds the requested amount is held in an internal buffer for the next read operation. The decompression logic could cause urllib3 to fully decode a small amount of highly compressed data in a single operation. This can result in excessive resource consumption (high CPU usage and massive memory allocation for the decompressed data. |
| 10 | CVE-2026-97687 — urllib3: urllib3: Traffic interception via HTTPS proxy TLS configuration override | 2 | 2 | No | P3 / Fix on Upgrade | 6.41 | Vulnerability CVE-2026-97687 Severity: HIGH Package: urllib3 Fixed Version: 2.8.0 Link: \[CVE-2026-97687\](https://avd.aquasec.com/nvd/cve-2026-97687) urllib3 is an HTTP client library for Python. From 1.26.0 until 2.8.0, the proxy_ssl_context, proxy_assert_hostname, proxy_assert_fingerprint, ssl_context, cert_reqs, verify_mode, use_forwarding_for_https=True, and CERT_NONE configuration paths fail to remain separated because target-server TLS settings are incorrectly applied to the HTTPS proxy connection. The trigger is that an application uses an HTTPS proxy and configures target-server TLS settings that must remain separate from the proxy TLS handshake, including HTTPS forwarding with target-specific identity or credentials. Applying cert_reqs=CERT_NONE can overwrite proxy_ssl_context.verify_mode in place, and the mutation persists so later connections reusing the same context may connect to the HTTPS proxy without certificate verification. The attack mechanism is that an attacker intercepts and impersonates the HTTPS proxy after the effective proxy policy accepts the attacker's certificate. The impact is that the attacker can observe or modify forwarded traffic or receive a target TLS client certificate, while CONNECT tunneling still preserves the separate end-to-end target TLS connection. This issue is fixed in version 2.8.0. |

---

## Stale-Assumption / Invalidated Deferral Alerts

| Finding ID | Asset | CVE | Decision ID | Status | Violated Predicates | Owner |
|------------|-------|-----|-------------|--------|---------------------|-------|
| fid_v2_1e518f499e9792b2612c | internal-svc.example.invalid | CVE-2021-33503 | dec-lab-urllib3-dos-defer | deferred_invalidated | kev_flipped, epss_exceeded | core-infra@secops.example.invalid |
| fid_v2_e5e1f25822b04c93b736 | edge-api.example.invalid | CVE-2021-33503 | dec-lab-urllib3-dos-defer | deferred_invalidated | kev_flipped, epss_exceeded | core-infra@secops.example.invalid |

---

## Scan-over-Scan Remediation Velocity (`lab-wave-1` -> `lab-wave-2`)

| Velocity Metric | Count |
|-----------------|-------|
| Baseline Total Findings | 242 |
| Target Total Findings | 243 |
| Persisting Findings | 242 |
| Newly Introduced High-Risk (All New) | 1 (1) |
| Threat-Intel Escalated | 4 |
| Verified Remediated (Patched / Asset Missing) | 0 (0 / 0) |
| Invalidated Assumptions | 2 |
| Shadow Assets New / Resolved | 0 / 0 |

---

## Shadow / Unmatched Asset Disclosure

| Asset ID | Hostname / IP / Target | Exposed | Findings | KEVs | Max Op Score |
|----------|------------------------|---------|----------|------|--------------|
| aid_v2_f5abd38bc2af20a821c8 | shadow-rogue.example.invalid | Yes | 6 | 0 | 10.00 |
| aid_v2_0759cdd5ddad327131ec | dvwa.example.invalid | Yes | 2 | 0 | 3.24 |

---

## Provenance & Integrity Footer

- **Run ID:** lab-wave-2 | **Created (UTC):** 2026-12-03T03:58:41.234180Z | **Manifest Digest:** sha256:7edf27d736177a1f8d7908c3f72343b1d7b9638f3ac6ff0ca14db0e7f8966e44
- **Threat Intel Feeds:** EPSS=v2025.03.14 (2026-11-30T00:00:00+0000), KEV=2026.11.30 (2026-11-30T00:00:00Z), NVD=Offline (5 CVEs)