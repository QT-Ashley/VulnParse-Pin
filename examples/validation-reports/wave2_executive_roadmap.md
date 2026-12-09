> **Executive Reader Summary — Wave 2 Executive Remediation Roadmap**
>
> - Synthesizes **243 Wave 2 findings** across **5 targets** (`3` managed, `2` Shadow IT) into BOD 26-04 SLA buckets and **14 Minimum Patch Set actions**.
> - Highlights **4 CISA KEVs**, **2 Pre-KEV velocity breakouts**, and **2 invalidated deferrals** requiring immediate re-triage.
> - See [`executive_validation_report.md`](executive_validation_report.md) for the plain-English narrative or open [`wave2_remediation_simulator.html`](wave2_remediation_simulator.html) for interactive what-if modeling.

---
# Executive Vulnerability Summary & Client Remediation Roadmap

- **Run ID:** lab-wave-2
- **Triage Profile:** bod-26-04
- **Generated At (UTC):** 2026-12-08T06:02:43.885408Z
- **RunManifest Digest:** sha256:5b647e2e2e4437da972a1e4c578e1449d1426fe1a8d6ddf0e635a8c0b0fed549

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
| Average / Max Operational Score | 5.11 / 10.00 |

---

## BOD 26-04 / Priority SLA Remediation Roadmap

| SLA Bucket | SSVC Action | Findings | Assets | KEVs | Max Op Score |
|------------|-------------|----------|--------|------|--------------|
| 3-day + Forensic Triage | Act | 6 | 3 | 3 | 10.00 |
| 14-day | Act | 21 | 3 | 1 | 10.00 |
| 60-day | Attend | 12 | 2 | 0 | 9.68 |
| Fix on Upgrade | Track | 204 | 5 | 0 | 9.96 |

### 3-day + Forensic Triage (Act)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_17b3afa558e70329ecba | edge-api.example.invalid | CVE-2021-44228 | platform-sec@secops.example.invalid | P1 | 10.00 | Yes | active |
| fid_v2_77e0b463926be704de7f | edge-api.example.invalid | CVE-2024-3094 | platform-sec@secops.example.invalid | P1 | 10.00 | Yes | active |
| fid_v2_e5e1f25822b04c93b736 | edge-api.example.invalid | CVE-2021-33503 | platform-sec@secops.example.invalid | P1 | 10.00 | Yes | deferred_invalidated |
| fid_v2_ebd76ca15cd8a090e43a | shadow-rogue.example.invalid | VPP Lab Shadow Rogue Unauthenticated Admin Console | Unassigned | P1 | 10.00 | No | active |
| fid_v2_4491bf069b68bdede1cc | juice-shop.example.invalid | Command Injection in marsdb | appsec@secops.example.invalid | P1 | 8.16 | No | active |
| fid_v2_261a248f081f2f59afa5 | edge-api.example.invalid | GHSA-35jh-r3h4-6jhm high vulnerability for lodash package | platform-sec@secops.example.invalid | P1 | 6.86 | No | active |

### 14-day (Act)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_e4cc52ca7d88ccb7f58c | edge-api.example.invalid | CVE-2023-43804 | platform-sec@secops.example.invalid | P1 | 10.00 | No | active |
| fid_v2_1e518f499e9792b2612c | internal-svc.example.invalid | CVE-2021-33503 | core-infra@secops.example.invalid | P1 | 10.00 | Yes | deferred_invalidated |
| fid_v2_dd96111398997d1449be | edge-api.example.invalid | CVE-2021-23337 | platform-sec@secops.example.invalid | P1 | 8.63 | No | active |
| fid_v2_97df41c3c6f44cb48ae9 | edge-api.example.invalid | VPP Lab Exposed Spring Actuator Env | platform-sec@secops.example.invalid | P1 | 8.12 | No | active |
| fid_v2_bebd923672ec07e4ef6a | edge-api.example.invalid | CVE-2024-56201 | platform-sec@secops.example.invalid | P1 | 6.91 | No | active |
| fid_v2_df3acd0bd0d70d7d3f1a | juice-shop.example.invalid | CVE-2021-23337 | appsec@secops.example.invalid | P1 | 6.74 | No | active |
| fid_v2_f2e39257bc777a2144e3 | edge-api.example.invalid | CVE-2024-56326 | platform-sec@secops.example.invalid | P1 | 6.28 | No | active |
| fid_v2_66eb0a40e9acac7f490d | edge-api.example.invalid | CVE-2021-44832 | platform-sec@secops.example.invalid | P1 | 6.27 | No | active |
| fid_v2_24b943623691161d37a4 | edge-api.example.invalid | CVE-2026-21441 | platform-sec@secops.example.invalid | P1 | 6.09 | No | active |
| fid_v2_abd7835347cc4b5578e2 | edge-api.example.invalid | CVE-2023-49083 | platform-sec@secops.example.invalid | P1 | 6.09 | No | active |
| fid_v2_22a69e77ef517398da72 | juice-shop.example.invalid | CVE-2026-87018 | appsec@secops.example.invalid | P1 | 5.78 | No | active |
| fid_v2_4a770b9710b64ef9424d | edge-api.example.invalid | Opengrep Finding: sast.rules.vpp-python-shell-injection | platform-sec@secops.example.invalid | P1 | 5.37 | No | active |
| fid_v2_b626c5cec9e7f835ef0d | edge-api.example.invalid | CVE-2025-27516 | platform-sec@secops.example.invalid | P1 | 4.84 | No | active |
| fid_v2_ac554e8375fb4968f508 | juice-shop.example.invalid | CVE-2026-126346 | appsec@secops.example.invalid | P1 | 4.78 | No | active |
| fid_v2_799c008e5abe5256433f | juice-shop.example.invalid | CVE-2026-101910 | appsec@secops.example.invalid | P1 | 4.53 | No | active |

### 60-day (Attend)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_dd38a945499c3717ff93 | internal-svc.example.invalid | CVE-2023-43804 | core-infra@secops.example.invalid | P2 | 9.68 | No | active |
| fid_v2_92a3d093a1b1286524d1 | edge-api.example.invalid | CVE-2023-26136 | platform-sec@secops.example.invalid | P2 | 7.44 | No | active |
| fid_v2_657ccc3f87a2bc9d3ebd | edge-api.example.invalid | GHSA-9hjg-9r4m-mvj7 medium vulnerability for requests package | platform-sec@secops.example.invalid | P2 | 5.51 | No | active |
| fid_v2_b01bb506ddc4cd9eabc9 | edge-api.example.invalid | CVE-2023-32681 | platform-sec@secops.example.invalid | P2 | 5.22 | No | active |
| fid_v2_e413c5098e6039a668f2 | edge-api.example.invalid | Opengrep Finding: sast.rules.vpp-python-sqli-fstring | platform-sec@secops.example.invalid | P2 | 5.06 | No | active |
| fid_v2_76cadebfc5775f5ebe1c | edge-api.example.invalid | CVE-2024-47081 | platform-sec@secops.example.invalid | P2 | 4.72 | No | active |
| fid_v2_5e6a9e74cdbc2f8563dd | internal-svc.example.invalid | CVE-2026-21441 | core-infra@secops.example.invalid | P2 | 4.69 | No | active |
| fid_v2_001d24615a285e967343 | edge-api.example.invalid | Opengrep Finding: sast.rules.vpp-python-hardcoded-secret | platform-sec@secops.example.invalid | P2 | 4.12 | No | active |
| fid_v2_8a48e286820bc80e6ec8 | internal-svc.example.invalid | CVE-2023-32681 | core-infra@secops.example.invalid | P2 | 3.81 | No | active |
| fid_v2_860a8bb30fe82b2769c4 | internal-svc.example.invalid | CVE-2024-47081 | core-infra@secops.example.invalid | P2 | 3.31 | No | active |
| fid_v2_97151d109dd473d6e62b | internal-svc.example.invalid | CVE-2023-45803 | core-infra@secops.example.invalid | P2 | 2.93 | No | active |
| fid_v2_484195116314bbfd519b | internal-svc.example.invalid | CVE-2024-37891 | core-infra@secops.example.invalid | P2 | 2.75 | No | active |

### Fix on Upgrade (Track)

| Finding ID | Asset | CVE / Title | Owner | Tier | Op Score | KEV | Status |
|------------|-------|-------------|-------|------|----------|-----|--------|
| fid_v2_6bea85946e95be073d4c | edge-api.example.invalid | CVE-2020-14343 | platform-sec@secops.example.invalid | P3 | 9.96 | No | active |
| fid_v2_f8508291f9ffd9019312 | juice-shop.example.invalid | CVE-2026-106446 | appsec@secops.example.invalid | P3 | 9.36 | No | active |
| fid_v2_ba784abb39c5fc1c6a3c | edge-api.example.invalid | CVE-2020-25659 | platform-sec@secops.example.invalid | P3 | 7.73 | No | active |
| fid_v2_7cfe8fbe7dc7fc840824 | juice-shop.example.invalid | CVE-2022-24785 | appsec@secops.example.invalid | P3 | 7.42 | No | active |
| fid_v2_d1bb07622c003242a03f | juice-shop.example.invalid | CVE-2016-4055 | appsec@secops.example.invalid | P3 | 7.42 | No | active |
| fid_v2_4faa58f9e8981704bca0 | juice-shop.example.invalid | CVE-2026-90711 | appsec@secops.example.invalid | P3 | 7.11 | No | active |
| fid_v2_23d0e4662e93abeb9c65 | edge-api.example.invalid | CVE-2020-36242 | platform-sec@secops.example.invalid | P3 | 7.09 | No | active |
| fid_v2_5d7808e4b3ef37886170 | juice-shop.example.invalid | CVE-2026-106445 | appsec@secops.example.invalid | P3 | 7.03 | No | active |
| fid_v2_8b32c6f0601fc924fcff | juice-shop.example.invalid | CVE-2015-9235 | appsec@secops.example.invalid | P3 | 7.03 | No | active |
| fid_v2_40e35ffc6d3282bde385 | juice-shop.example.invalid | CVE-2019-10744 | appsec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_4a0614b24dcf0476a2b3 | juice-shop.example.invalid | CVE-2023-46233 | appsec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_850191be1dbb0b4e8474 | juice-shop.example.invalid | CVE-2026-71851 | appsec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_c79a159822ef1671a56d | edge-api.example.invalid | CVE-2021-45105 | platform-sec@secops.example.invalid | P3 | 6.78 | No | active |
| fid_v2_d3da1b81e7e81e009637 | edge-api.example.invalid | GHSA-jfh8-c2jp-5v3q critical vulnerability for log4j-core package | platform-sec@secops.example.invalid | P3 | 6.75 | No | active |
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
- **fid_v2_dd96111398997d1449be** on edge-api.example.invalid — CVE-2021-23337 (Tier=P1, SLA=14-day, Op=8.63)
- **fid_v2_97df41c3c6f44cb48ae9** on edge-api.example.invalid — VPP Lab Exposed Spring Actuator Env (Tier=P1, SLA=14-day, Op=8.12)
- **fid_v2_bebd923672ec07e4ef6a** on edge-api.example.invalid — CVE-2024-56201 (Tier=P1, SLA=14-day, Op=6.91)
- **fid_v2_261a248f081f2f59afa5** on edge-api.example.invalid — GHSA-35jh-r3h4-6jhm high vulnerability for lodash package (Tier=P1, SLA=3-day + Forensic Triage, Op=6.86)
- **fid_v2_f2e39257bc777a2144e3** on edge-api.example.invalid — CVE-2024-56326 (Tier=P1, SLA=14-day, Op=6.28)
- **fid_v2_66eb0a40e9acac7f490d** on edge-api.example.invalid — CVE-2021-44832 (Tier=P1, SLA=14-day, Op=6.27)

### Owner: appsec@secops.example.invalid (97 findings across 1 asset(s))

- **fid_v2_4491bf069b68bdede1cc** on juice-shop.example.invalid — Command Injection in marsdb (Tier=P1, SLA=3-day + Forensic Triage, Op=8.16)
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
- **fid_v2_aee0bc3c0d40a4ea587e** on shadow-rogue.example.invalid — CVE-1999-0524 (Tier=P4, SLA=Fix on Upgrade, Op=2.09)
- **fid_v2_c7ff3322fc133ec48e1e** on dvwa.example.invalid — CVE-1999-0524 (Tier=P4, SLA=Fix on Upgrade, Op=2.09)

---

## Top Remediation Actions ("Minimum Patch Sets")

| Rank | Action ID | Type | Title | Target Key | Findings | Assets | KEV | P1 | Pre-KEV | Risk Reduced | Cum. Share |
|------|-----------|------|-------|------------|----------|--------|-----|----|---------|--------------|------------|
| 1 | rem_6669fca5a4b5 | rebuild_image | Rebuild and redeploy image app/edge-api | app/edge-api | 117 | 1 | 3 | 16 | 1 | 609.01 | 49.0% |
| 2 | rem_93e0e7f60740 | rebuild_image | Rebuild and redeploy image app/internal-svc | app/internal-svc | 18 | 1 | 1 | 1 | 1 | 76.31 | 55.2% |
| 3 | rem_8b17be4b4d76 | rebuild_image | Rebuild and redeploy image app/juice-shop | app/juice-shop | 97 | 1 | 0 | 8 | 0 | 504.48 | 95.8% |
| 4 | rem_8aa55a6f73ef | fix_code_location | Fix CWE-306 in http://198.51.100.99:8888/admin/console | http://198.51.100.99:8888/admin/console\|CWE-306 | 1 | 1 | 0 | 1 | 0 | 10.00 | 96.6% |
| 5 | rem_eed00286729f | fix_code_location | Fix CWE-78 in app/edge-api/vuln_handlers.py | app/edge-api/vuln_handlers.py\|CWE-78 | 1 | 1 | 0 | 1 | 0 | 5.37 | 97.0% |
| 6 | rem_a2f918d0c718 | fix_code_location | Fix CWE-89 in app/edge-api/vuln_handlers.py | app/edge-api/vuln_handlers.py\|CWE-89 | 1 | 1 | 0 | 0 | 0 | 5.06 | 97.4% |
| 7 | rem_32fa37ff8bcd | fix_code_location | Fix CWE-798 in app/edge-api/vuln_handlers.py | app/edge-api/vuln_handlers.py\|CWE-798 | 1 | 1 | 0 | 0 | 0 | 4.12 | 97.8% |
| 8 | rem_f204d704a3d1 | remediate_service | Remediate tcp/8888: Disable the TRACE and TRACK methods in your web server configuration. Please ... | aid_v2_f5abd38bc2af20a821c8\|8888\|tcp\|disable the trace and track methods in your web server configuration. pl#92b80d54 | 1 | 1 | 0 | 0 | 0 | 6.36 | 98.3% |
| 9 | rem_6a6ac4d6582b | remediate_service | Remediate tcp/8888: Delete the listed files or restrict access to them. | aid_v2_f5abd38bc2af20a821c8\|8888\|tcp\|delete the listed files or restrict access to them | 1 | 1 | 0 | 0 | 0 | 5.80 | 98.8% |
| 10 | rem_a1e45ad3d789 | remediate_service | Remediate tcp/8888: No known solution was made available for at least one year since the disclosu... | aid_v2_f5abd38bc2af20a821c8\|8888\|tcp\|no known solution was made available for at least one year since the dis#718288dc | 1 | 1 | 0 | 0 | 0 | 4.78 | 99.1% |
| 11 | rem_49927ba20053 | remediate_service | Remediate service: To disable TCP timestamps on linux add the line 'net.ipv4.tcp_timestamps = 0'... | aid_v2_0759cdd5ddad327131ec\|0\|tcp\|to disable tcp timestamps on linux add the line 'net.ipv4.tcp_timestamps#3285edcd | 1 | 1 | 0 | 0 | 0 | 3.24 | 99.4% |
| 12 | rem_1269a4a3ceaf | remediate_service | Remediate service: To disable TCP timestamps on linux add the line 'net.ipv4.tcp_timestamps = 0'... | aid_v2_f5abd38bc2af20a821c8\|0\|tcp\|to disable tcp timestamps on linux add the line 'net.ipv4.tcp_timestamps#3285edcd | 1 | 1 | 0 | 0 | 0 | 3.24 | 99.7% |
| 13 | rem_896ed50ea034 | remediate_service | Remediate service: Various mitigations are possible: - Disable the support for ICMP timestamp on... | aid_v2_f5abd38bc2af20a821c8\|0\|icmp\|various mitigations are possible: - disable the support for icmp timesta#65a301f3 | 1 | 1 | 0 | 0 | 0 | 2.09 | 99.8% |
| 14 | rem_2e1276781a0f | remediate_service | Remediate service: Various mitigations are possible: - Disable the support for ICMP timestamp on... | aid_v2_0759cdd5ddad327131ec\|0\|icmp\|various mitigations are possible: - disable the support for icmp timesta#65a301f3 | 1 | 1 | 0 | 0 | 0 | 2.09 | 100.0% |

---

## Pre-KEV Breakouts

| Finding ID | Asset | CVE | Tier | Op Score | Pre-KEV Score | EPSS (7d / 30d / Slope) | Reasons |
|------------|-------|-----|------|----------|---------------|-------------------------|---------|
| fid_v2_e4cc52ca7d88ccb7f58c | edge-api.example.invalid | CVE-2023-43804 | P1 | 10.00 | 0.97 | 0.560 / 0.605 / 0.138 | velocity_surge (positive, contrib=+2.000); verified_exploit=True (positive, contrib=+1.408); high_epss (positive, contrib=+1.282); epss_percentile=0.9850 (positive, contrib=+0.859); epss_delta_30d=+0.6050 (positive, contrib=+0.576) |
| fid_v2_dd38a945499c3717ff93 | internal-svc.example.invalid | CVE-2023-43804 | P2 | 9.68 | 0.97 | 0.560 / 0.605 / 0.138 | velocity_surge (positive, contrib=+2.000); verified_exploit=True (positive, contrib=+1.408); high_epss (positive, contrib=+1.282); epss_percentile=0.9850 (positive, contrib=+0.859); epss_delta_30d=+0.6050 (positive, contrib=+0.576) |

---

## ACI@3.0 ML Feature Attributions

| Finding ID | Asset | Model | ML Conf | ML Capabilities | Feature Attributions |
|------------|-------|-------|---------|-----------------|----------------------|
| fid_v2_66eb0a40e9acac7f490d | edge-api.example.invalid | aci_v3_core | 0.97 | remote_execution (0.97), initial_access (0.59), deserialization (0.04), command_execution (0.04), auth_bypass (0.01), ssrf (0.01), privilege_escalation (0.01), negated_false_positive (0.01), sql_injection (0.01) | rce (+1.325); execution (+0.956); bg:code_execution (+0.936); bg:remote_code (+0.936); code (+0.936) |
| fid_v2_4a770b9710b64ef9424d | edge-api.example.invalid | aci_v3_core | 0.96 | command_execution (0.96), remote_execution (0.72), initial_access (0.24), sql_injection (0.04), negated_false_positive (0.03), auth_bypass (0.01), privilege_escalation (0.01), deserialization (0.01), ssrf (0.01) | command (+1.641); bg:command_execution (+1.215); execution (+1.095); bg:command_injection (+0.831); injection (+0.757) |
| fid_v2_e413c5098e6039a668f2 | edge-api.example.invalid | aci_v3_core | 0.77 | sql_injection (0.77), negated_false_positive (0.08), remote_execution (0.04), command_execution (0.03), auth_bypass (0.03), initial_access (0.02), deserialization (0.02), privilege_escalation (0.02), ssrf (0.01) | bg:sql_injection (+1.372); sql (+1.372); injection (+1.140); tag:cwe-89 (+0.507); finding (+0.029) |
| fid_v2_666a632c04f057e92e4e | juice-shop.example.invalid | aci_v3_core | 0.76 | initial_access (0.76), remote_execution (0.21), negated_false_positive (0.12), auth_bypass (0.03), ssrf (0.02), deserialization (0.01), sql_injection (0.01), privilege_escalation (0.01), command_execution (0.01) | unauthenticated (+1.617); request (+0.797); default (+0.740); input (+0.523); code (+0.497) |
| fid_v2_4faa58f9e8981704bca0 | juice-shop.example.invalid | aci_v3_core | 0.71 | initial_access (0.71), remote_execution (0.19), auth_bypass (0.03), ssrf (0.03), command_execution (0.02), negated_false_positive (0.02), sql_injection (0.02), privilege_escalation (0.02), deserialization (0.01) | unauthenticated (+1.617); request (+0.797); in (+0.381); version (-0.362); access (+0.294) |
| fid_v2_0d2b9c39846cabef9834 | juice-shop.example.invalid | aci_v3_core | 0.71 | initial_access (0.71), remote_execution (0.13), negated_false_positive (0.08), auth_bypass (0.03), ssrf (0.02), deserialization (0.01), privilege_escalation (0.01), sql_injection (0.01), command_execution (0.01) | unauthenticated (+1.617); request (+0.797); default (+0.740); input (+0.523); code (+0.497) |
| fid_v2_6bea85946e95be073d4c | edge-api.example.invalid | aci_v3_core | 0.68 | remote_execution (0.68), initial_access (0.40), command_execution (0.06), negated_false_positive (0.02), deserialization (0.02), privilege_escalation (0.02), ssrf (0.02), auth_bypass (0.01), sql_injection (0.01) | execution (+0.956); bg:code_execution (+0.936); code (+0.936); arbitrary (+0.577); input (+0.437) |
| fid_v2_d3da1b81e7e81e009637 | edge-api.example.invalid | aci_v3_core | 0.68 | remote_execution (0.68), initial_access (0.23), sql_injection (0.10), command_execution (0.03), deserialization (0.02), negated_false_positive (0.02), auth_bypass (0.01), privilege_escalation (0.01), ssrf (0.01) | bg:remote_code (+0.936); code (+0.936); remote (+0.915); version (-0.385); injection (+0.361) |
| fid_v2_f4db7019402fc8d7e706 | edge-api.example.invalid | aci_v3_core | 0.64 | negated_false_positive (0.64), command_execution (0.02), initial_access (0.02), deserialization (0.01), privilege_escalation (0.01), ssrf (0.01), auth_bypass (0.01), sql_injection (0.01), remote_execution (0.00) | neg:vulnerable (+1.194); not (+1.166); neg_bg:not_vulnerable (+0.773); is (+0.502); to (-0.433) |
| fid_v2_4e5c18cdebfbe5acbd1f | juice-shop.example.invalid | aci_v3_core | 0.60 | initial_access (0.60), remote_execution (0.37), negated_false_positive (0.03), ssrf (0.03), sql_injection (0.02), deserialization (0.02), command_execution (0.02), privilege_escalation (0.02), auth_bypass (0.02) | unauthenticated (+1.617); request (+0.797); remote (+0.412); version (-0.362); enables (+0.334) |
| fid_v2_030c742ab92e1ba16104 | juice-shop.example.invalid | aci_v3_core | 0.59 | initial_access (0.59), negated_false_positive (0.40), auth_bypass (0.06), ssrf (0.02), remote_execution (0.02), command_execution (0.01), privilege_escalation (0.01), sql_injection (0.00), deserialization (0.00) | unauthenticated (+1.617); bypass (+1.081); request (+0.797); default (+0.740); input (+0.523) |
| fid_v2_ebd76ca15cd8a090e43a | shadow-rogue.example.invalid | aci_v3_core | 0.58 | remote_execution (0.58), initial_access (0.46), command_execution (0.07), negated_false_positive (0.06), auth_bypass (0.04), sql_injection (0.02), deserialization (0.02), privilege_escalation (0.02), ssrf (0.01) | unauthenticated (+1.095); execution (+0.956); shell (+0.453); admin (-0.088); tag:panel (-0.046) |
| fid_v2_f8508291f9ffd9019312 | juice-shop.example.invalid | aci_v3_core | 0.56 | remote_execution (0.56), command_execution (0.09), initial_access (0.08), negated_false_positive (0.05), sql_injection (0.03), deserialization (0.02), ssrf (0.01), privilege_escalation (0.01), auth_bypass (0.01) | execution (+0.956); bg:code_execution (+0.936); code (+0.936); not (-0.512); version (-0.385) |
| fid_v2_c29ab26a08e371bff7e1 | juice-shop.example.invalid | aci_v3_core | 0.54 | initial_access (0.54), remote_execution (0.17), negated_false_positive (0.07), ssrf (0.04), privilege_escalation (0.02), sql_injection (0.01), auth_bypass (0.01), deserialization (0.01), command_execution (0.01) | unauthenticated (+1.617); request (+0.797); remote (+0.412); not (-0.400); in (+0.381) |
| fid_v2_3b21435458bfba5c4a09 | juice-shop.example.invalid | aci_v3_core | 0.53 | initial_access (0.53), auth_bypass (0.19), ssrf (0.04), negated_false_positive (0.03), remote_execution (0.02), privilege_escalation (0.02), sql_injection (0.02), command_execution (0.01), deserialization (0.01) | bypass (+1.081); request (+0.797); allows (+0.391); in (+0.381); version (-0.362) |
| fid_v2_17b3afa558e70329ecba | edge-api.example.invalid | aci_v3_core | 0.52 | initial_access (0.52), remote_execution (0.22), negated_false_positive (0.07), deserialization (0.05), auth_bypass (0.02), command_execution (0.02), sql_injection (0.02), privilege_escalation (0.02), ssrf (0.02) | tag:rce (+1.289); num:in_kev (+0.936); num:has_exploit (+0.608); http (-0.143); num:remote_port (-0.131) |
| fid_v2_211b2dddca6a0205a6a4 | juice-shop.example.invalid | aci_v3_core | 0.51 | initial_access (0.51), auth_bypass (0.15), negated_false_positive (0.04), ssrf (0.03), remote_execution (0.02), privilege_escalation (0.02), sql_injection (0.02), command_execution (0.01), deserialization (0.01) | bypass (+1.081); request (+0.797); default (+0.740); in (+0.381); version (-0.362) |
| fid_v2_c55b3bc3118a9a0afb33 | juice-shop.example.invalid | aci_v3_core | 0.49 | initial_access (0.49), remote_execution (0.15), ssrf (0.04), auth_bypass (0.03), deserialization (0.03), sql_injection (0.03), negated_false_positive (0.03), privilege_escalation (0.02), command_execution (0.02) | unauthenticated (+1.617); in (+0.381); version (-0.362); attacker (+0.300); internal (+0.277) |
| fid_v2_dd96111398997d1449be | edge-api.example.invalid | aci_v3_core | 0.43 | command_execution (0.43), remote_execution (0.36), initial_access (0.06), sql_injection (0.06), negated_false_positive (0.04), privilege_escalation (0.02), ssrf (0.01), deserialization (0.01), auth_bypass (0.01) | command (+1.641); injection (+0.757); bg:command_injection (+0.612); template (+0.430); version (-0.153) |
| fid_v2_df3acd0bd0d70d7d3f1a | juice-shop.example.invalid | aci_v3_core | 0.43 | command_execution (0.43), remote_execution (0.36), initial_access (0.06), sql_injection (0.06), negated_false_positive (0.04), privilege_escalation (0.02), ssrf (0.01), deserialization (0.01), auth_bypass (0.01) | command (+1.641); injection (+0.757); bg:command_injection (+0.612); template (+0.430); version (-0.153) |
| fid_v2_222ae661837331f4fda4 | edge-api.example.invalid | aci_v3_core | 0.43 | negated_false_positive (0.43), auth_bypass (0.09), initial_access (0.05), deserialization (0.01), privilege_escalation (0.01), command_execution (0.01), ssrf (0.01), sql_injection (0.01), remote_execution (0.01) | not (+1.166); patched (+1.080); is (+0.502); to (-0.433); version (-0.231) |
| fid_v2_c83ee37211cf8d60f4c2 | edge-api.example.invalid | aci_v3_core | 0.39 | negated_false_positive (0.39), initial_access (0.09), ssrf (0.04), auth_bypass (0.03), sql_injection (0.02), privilege_escalation (0.01), command_execution (0.01), deserialization (0.01), remote_execution (0.01) | not (+1.166); patched (+1.080); is (+0.502); in (-0.454); to (-0.433) |
| fid_v2_b1177bf36f67d2f60cb9 | internal-svc.example.invalid | aci_v3_core | 0.39 | negated_false_positive (0.39), initial_access (0.09), ssrf (0.04), auth_bypass (0.03), sql_injection (0.02), privilege_escalation (0.01), command_execution (0.01), deserialization (0.01), remote_execution (0.01) | not (+1.166); patched (+1.080); is (+0.502); in (-0.454); to (-0.433) |
| fid_v2_dfcdf3459c65a0ca1739 | edge-api.example.invalid | aci_v3_core | 0.37 | initial_access (0.37), remote_execution (0.11), negated_false_positive (0.03), auth_bypass (0.03), deserialization (0.03), sql_injection (0.02), privilege_escalation (0.02), ssrf (0.02), command_execution (0.01) | code (+0.497); allows (+0.391); in (+0.381); version (-0.362); attacker (+0.300) |
| fid_v2_b9da67f725c3ebe7828c | juice-shop.example.invalid | aci_v3_core | 0.37 | initial_access (0.37), remote_execution (0.19), negated_false_positive (0.06), sql_injection (0.04), ssrf (0.03), command_execution (0.02), privilege_escalation (0.01), deserialization (0.01), auth_bypass (0.01) | unauthenticated (+1.617); request (+0.797); remote (+0.412); not (-0.400); in (+0.381) |
| fid_v2_bc042073023bb9aa85ed | edge-api.example.invalid | aci_v3_core | 0.36 | negated_false_positive (0.36), initial_access (0.04), ssrf (0.03), privilege_escalation (0.01), deserialization (0.01), auth_bypass (0.01), sql_injection (0.01), remote_execution (0.01), command_execution (0.01) | not (+1.166); neg:and (+1.076); false (+0.769); is (+0.502); in (-0.454) |
| fid_v2_97151d109dd473d6e62b | internal-svc.example.invalid | aci_v3_core | 0.36 | negated_false_positive (0.36), initial_access (0.04), ssrf (0.03), privilege_escalation (0.01), deserialization (0.01), auth_bypass (0.01), sql_injection (0.01), remote_execution (0.01), command_execution (0.01) | not (+1.166); neg:and (+1.076); false (+0.769); is (+0.502); in (-0.454) |
| fid_v2_8c1782ef6834c7448941 | edge-api.example.invalid | aci_v3_core | 0.36 | negated_false_positive (0.36), initial_access (0.07), remote_execution (0.02), ssrf (0.02), sql_injection (0.02), command_execution (0.02), deserialization (0.02), privilege_escalation (0.02), auth_bypass (0.01) | not (+1.166); patched (+1.080); is (+0.502); in (-0.454); to (-0.433) |
| fid_v2_4491bf069b68bdede1cc | juice-shop.example.invalid | aci_v3_core | 0.35 | command_execution (0.35), remote_execution (0.32), initial_access (0.12), sql_injection (0.06), negated_false_positive (0.05), privilege_escalation (0.02), ssrf (0.01), deserialization (0.01), auth_bypass (0.01) | command (+1.641); injection (+0.757); bg:command_injection (+0.612); arbitrary (+0.577); is (-0.164) |
| fid_v2_5fc25e2249b65dac5a33 | juice-shop.example.invalid | aci_v3_core | 0.35 | initial_access (0.35), auth_bypass (0.11), remote_execution (0.04), sql_injection (0.03), command_execution (0.03), negated_false_positive (0.02), privilege_escalation (0.02), ssrf (0.02), deserialization (0.01) | bypass (+1.081); check (-0.485); allows (+0.391); in (+0.381); version (-0.362) |
| fid_v2_2844b0865f49133fbcb8 | edge-api.example.invalid | aci_v3_core | 0.34 | initial_access (0.34), remote_execution (0.30), command_execution (0.09), auth_bypass (0.09), sql_injection (0.06), negated_false_positive (0.03), privilege_escalation (0.02), deserialization (0.01), ssrf (0.01) | bypass (+1.081); input (+0.523); code (+0.497); in (+0.381); version (-0.362) |
| fid_v2_47f14d3d915810dd3649 | juice-shop.example.invalid | aci_v3_core | 0.34 | initial_access (0.34), remote_execution (0.25), sql_injection (0.02), negated_false_positive (0.02), command_execution (0.02), deserialization (0.02), ssrf (0.02), privilege_escalation (0.02), auth_bypass (0.01) | unauthenticated (+1.617); remote (+0.412); in (+0.381); version (-0.362); response (-0.340) |
| fid_v2_9c52052cbad7c9624cb7 | juice-shop.example.invalid | aci_v3_core | 0.31 | negated_false_positive (0.31), auth_bypass (0.16), initial_access (0.10), privilege_escalation (0.02), command_execution (0.02), deserialization (0.02), remote_execution (0.01), ssrf (0.01), sql_injection (0.01) | not (+1.166); is (+0.502); neg:to (+0.466); to (-0.433); version (-0.231) |
| fid_v2_a8e1376a624991bbabd4 | juice-shop.example.invalid | aci_v3_core | 0.31 | negated_false_positive (0.31), initial_access (0.18), auth_bypass (0.04), ssrf (0.02), remote_execution (0.01), deserialization (0.01), privilege_escalation (0.01), sql_injection (0.01), command_execution (0.01) | not (+1.166); false (+0.769); is (+0.502); in (-0.454); neg:is (+0.317) |
| fid_v2_68fe6e1b1647692ce003 | juice-shop.example.invalid | aci_v3_core | 0.30 | negated_false_positive (0.30), initial_access (0.07), remote_execution (0.05), sql_injection (0.04), command_execution (0.03), privilege_escalation (0.02), ssrf (0.01), auth_bypass (0.01), deserialization (0.01) | not (+1.166); neg:and (+1.076); is (+0.502); in (-0.454); to (-0.433) |
| fid_v2_fb1834a2987323cd11a1 | edge-api.example.invalid | aci_v3_core | 0.30 | negated_false_positive (0.30), initial_access (0.11), ssrf (0.04), auth_bypass (0.03), remote_execution (0.03), deserialization (0.02), sql_injection (0.02), privilege_escalation (0.02), command_execution (0.01) | not (+1.166); false (+0.769); in (-0.454); request (-0.259); requests (+0.244) |
| fid_v2_1a3b2dedd8dad6f330fd | juice-shop.example.invalid | aci_v3_core | 0.30 | initial_access (0.30), remote_execution (0.24), auth_bypass (0.02), sql_injection (0.02), deserialization (0.02), privilege_escalation (0.01), command_execution (0.01), negated_false_positive (0.01), ssrf (0.01) | unauthenticated (+1.617); remote (+0.412); in (+0.381); version (-0.362); response (-0.340) |
| fid_v2_261a248f081f2f59afa5 | edge-api.example.invalid | aci_v3_core | 0.30 | remote_execution (0.30), command_execution (0.28), initial_access (0.12), sql_injection (0.11), negated_false_positive (0.04), privilege_escalation (0.02), ssrf (0.01), auth_bypass (0.01), deserialization (0.01) | bg:command_injection (+0.831); version (-0.385); injection (+0.361); command (+0.338); bg:injection_in (+0.233) |
| fid_v2_24b943623691161d37a4 | edge-api.example.invalid | aci_v3_core | 0.30 | negated_false_positive (0.30), auth_bypass (0.08), initial_access (0.05), ssrf (0.01), deserialization (0.01), privilege_escalation (0.01), sql_injection (0.01), command_execution (0.01), remote_execution (0.00) | not (+1.166); false (+0.769); is (+0.502); neg:to (+0.466); in (-0.454) |
| fid_v2_5e6a9e74cdbc2f8563dd | internal-svc.example.invalid | aci_v3_core | 0.30 | negated_false_positive (0.30), auth_bypass (0.08), initial_access (0.05), ssrf (0.01), deserialization (0.01), privilege_escalation (0.01), sql_injection (0.01), command_execution (0.01), remote_execution (0.00) | not (+1.166); false (+0.769); is (+0.502); neg:to (+0.466); in (-0.454) |
| fid_v2_5689eaf59cc7deb686ee | juice-shop.example.invalid | aci_v3_core | 0.29 | initial_access (0.29), remote_execution (0.17), negated_false_positive (0.06), command_execution (0.03), sql_injection (0.03), auth_bypass (0.02), ssrf (0.02), deserialization (0.02), privilege_escalation (0.02) | unauthenticated (+1.617); http (-0.143); os (+0.097); exposure (-0.025); metadata (-0.006) |
| fid_v2_ab561f1e01af01c43d83 | edge-api.example.invalid | aci_v3_core | 0.29 | remote_execution (0.29), initial_access (0.23), ssrf (0.04), deserialization (0.03), sql_injection (0.03), negated_false_positive (0.03), privilege_escalation (0.02), auth_bypass (0.02), command_execution (0.02) | code (+0.936); remote (+0.915); response (-0.205); request (-0.198); to (-0.159) |
| fid_v2_68b61e0bd732ace7b979 | juice-shop.example.invalid | aci_v3_core | 0.29 | remote_execution (0.29), initial_access (0.23), ssrf (0.04), deserialization (0.03), sql_injection (0.03), negated_false_positive (0.03), privilege_escalation (0.02), auth_bypass (0.02), command_execution (0.02) | code (+0.936); remote (+0.915); response (-0.205); request (-0.198); to (-0.159) |
| fid_v2_aee0bc3c0d40a4ea587e | shadow-rogue.example.invalid | aci_v3_core | 0.29 | remote_execution (0.29), initial_access (0.23), ssrf (0.04), deserialization (0.03), sql_injection (0.03), negated_false_positive (0.03), privilege_escalation (0.02), auth_bypass (0.02), command_execution (0.02) | code (+0.936); remote (+0.915); response (-0.205); request (-0.198); to (-0.159) |
| fid_v2_c7ff3322fc133ec48e1e | dvwa.example.invalid | aci_v3_core | 0.29 | remote_execution (0.29), initial_access (0.23), ssrf (0.04), deserialization (0.03), sql_injection (0.03), negated_false_positive (0.03), privilege_escalation (0.02), auth_bypass (0.02), command_execution (0.02) | code (+0.936); remote (+0.915); response (-0.205); request (-0.198); to (-0.159) |
| fid_v2_b93618a9485fc528253b | internal-svc.example.invalid | aci_v3_core | 0.29 | remote_execution (0.29), initial_access (0.23), ssrf (0.04), deserialization (0.03), sql_injection (0.03), negated_false_positive (0.03), privilege_escalation (0.02), auth_bypass (0.02), command_execution (0.02) | code (+0.936); remote (+0.915); response (-0.205); request (-0.198); to (-0.159) |
| fid_v2_b6fe727c9b04acd34662 | juice-shop.example.invalid | aci_v3_core | 0.27 | negated_false_positive (0.27), remote_execution (0.05), initial_access (0.04), auth_bypass (0.03), deserialization (0.02), sql_injection (0.02), privilege_escalation (0.02), ssrf (0.02), command_execution (0.02) | not (+1.166); version (-0.231) |
| fid_v2_a8505107892f9743d850 | edge-api.example.invalid | aci_v3_core | 0.27 | remote_execution (0.27), sql_injection (0.09), initial_access (0.09), command_execution (0.05), negated_false_positive (0.02), privilege_escalation (0.02), deserialization (0.02), ssrf (0.02), auth_bypass (0.01) | code (+0.936); version (-0.385); injection (+0.361); template (+0.285); in (-0.192) |
| fid_v2_833f66c10123dc7dcbba | edge-api.example.invalid | aci_v3_core | 0.26 | initial_access (0.26), remote_execution (0.25), command_execution (0.04), deserialization (0.04), ssrf (0.03), sql_injection (0.02), negated_false_positive (0.02), privilege_escalation (0.02), auth_bypass (0.02) | remote (+0.412); in (+0.381); version (-0.362); attacker (+0.300); controlled (+0.285) |
| fid_v2_c79a159822ef1671a56d | edge-api.example.invalid | aci_v3_core | 0.26 | initial_access (0.26), negated_false_positive (0.10), remote_execution (0.06), auth_bypass (0.03), ssrf (0.02), privilege_escalation (0.02), deserialization (0.02), sql_injection (0.02), command_execution (0.01) | input (+0.523); not (-0.400); allows (+0.391); in (+0.381); version (-0.362) |

---

## Top Quick-Win Fixes

| # | CVE / Finding Root Cause | Findings | Assets Affected | KEV | Priority / SLA | Max Op Score | Recommended Fix |
|---|--------------------------|----------|-----------------|-----|----------------|--------------|-----------------|
| 1 | CVE-2021-33503 — python-urllib3: ReDoS in the parsing of authority part of URL | 2 | 2 | Yes | P1 / 14-day | 10.00 | Vulnerability CVE-2021-33503 Severity: HIGH Package: urllib3 Fixed Version: 1.26.5 Link: \[CVE-2021-33503\](https://avd.aquasec.com/nvd/cve-2021-33503) An issue was discovered in urllib3 before 1.26.5. When provided with a URL containing many @ characters in the authority component, the authority regular expression exhibits catastrophic backtracking, causing a denial of service if a URL were passed as a parameter or redirected to via an HTTP redirect. |
| 2 | CVE-2021-44228 — VPP Lab Edge Log4j2 JNDI Marker (CVE-2021-44228) | 1 | 1 | Yes | P1 / 3-day + Forensic Triage | 10.00 | Vulnerability CVE-2021-44228 Severity: CRITICAL Package: org.apache.logging.log4j:log4j-core Fixed Version: 2.15.0, 2.3.1, 2.12.2 Link: \[CVE-2021-44228\](https://avd.aquasec.com/nvd/cve-2021-44228) Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints. An attacker who can control log messages or log message parameters can execute arbitrary code loaded from LDAP servers when message lookup substitution is enabled. From log4j 2.15.0, this behavior has been disabled by default. From version 2.16.0 (along with 2.12.2, 2.12.3, and 2.3.1), this functionality has been completely removed. Note that this vulnerability is specific to log4j-core and does not affect log4net, log4cxx, or other Apache Logging Services projects. |
| 3 | CVE-2024-3094 — VPP Lab Wave 2 Legacy XZ Stream Probe (CVE-2024-3094) | 1 | 1 | Yes | P1 / 3-day + Forensic Triage | 10.00 | Apply vendor patch / mitigate exposure |
| 4 | TCP Timestamps Information Disclosure — TCP Timestamps Information Disclosure | 5 | 5 | No | P4 / Fix on Upgrade | 3.24 | To disable TCP timestamps on linux add the line 'net.ipv4.tcp_timestamps = 0' to sysctl.conf. Execute 'sysctl -p' to apply the settings at runtime. To disable TCP timestamps on Windows execute 'netsh int tcp set global timestamps=disabled' Starting with Windows Server 2008 and Vista, the timestamp can not be completely disabled. The default behavior of the TCP/IP stack on this Systems is to not use the Timestamp options when initiating TCP connections, but use them if the TCP peer that is initiating communication includes them in their synchronize (SYN) segment. See the references for more information. |
| 5 | CVE-1999-0524 — ICMP Timestamp Reply Information Disclosure | 5 | 5 | No | P4 / Fix on Upgrade | 2.72 | Various mitigations are possible: - Disable the support for ICMP timestamp on the remote host completely - Protect the remote host by a firewall, and block ICMP packets passing through the firewall in either direction (either completely or only for untrusted networks) |
| 6 | CVE-2023-43804 — python-urllib3: Cookie request header isn't stripped during cross-origin redirects | 2 | 2 | No | P1 / 14-day | 10.00 | Vulnerability CVE-2023-43804 Severity: HIGH Package: urllib3 Fixed Version: 2.0.6, 1.26.17 Link: \[CVE-2023-43804\](https://avd.aquasec.com/nvd/cve-2023-43804) urllib3 is a user-friendly HTTP client library for Python. urllib3 doesn't treat the \`Cookie\` HTTP header special or provide any helpers for managing cookies over HTTP, that is the responsibility of the user. However, it is possible for a user to specify a \`Cookie\` header and unknowingly leak information via HTTP redirects to a different origin if that user doesn't disable redirects explicitly. This issue has been patched in urllib3 version 1.26.17 or 2.0.5. |
| 7 | CVE-2021-23337 — nodejs-lodash: command injection via template | 2 | 2 | No | P1 / 14-day | 8.63 | Vulnerability CVE-2021-23337 Severity: HIGH Package: lodash Fixed Version: 4.17.21 Link: \[CVE-2021-23337\](https://avd.aquasec.com/nvd/cve-2021-23337) Lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function. |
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

- **Run ID:** lab-wave-2 | **Created (UTC):** 2026-12-08T06:02:42.755581Z | **Manifest Digest:** sha256:5b647e2e2e4437da972a1e4c578e1449d1426fe1a8d6ddf0e635a8c0b0fed549
- **Threat Intel Feeds:** EPSS=v2025.03.14 (2026-11-30T00:00:00+0000), KEV=2026.11.30 (2026-11-30T00:00:00Z), NVD=Offline (5 CVEs)