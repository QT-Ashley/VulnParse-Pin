# VulnParse-Pin v2.2.0 Runnable Examples

Ready-to-use configuration files, CI pipelines, workflow scripts, and deployment manifests for **VulnParse-Pin (`vpp`)**. See [`../plugins/vpp-mcp/README.md`](../plugins/vpp-mcp/README.md) for the MCP server plugin configuration (`vpp mcp`).

## Directory Map

| Path | Purpose |
| --- | --- |
| [`configs/assets.example.yaml`](configs/assets.example.yaml) | Pattern-based asset inventory rules covering all 5 resolution tiers (`asset_id`/`aliases`, exact IP/hostname/URI/image/repo, longest-prefix CIDR, globs) |
| [`configs/decisions.example.yaml`](configs/decisions.example.yaml) | Triage deferrals, mitigations, and acceptances with `assumptions` predicates (`in_kev`, `max_epss`, `max_epss_percentile`, `internet_facing`, `max_cvss`, `expires_at`) |
| [`validation-reports/`](validation-reports/README.md) | Sanitized 6-scanner Wave 1 -> Wave 2 validation pack ([`executive_validation_report.md`](validation-reports/executive_validation_report.md), [`wave2_remediation_simulator.html`](validation-reports/wave2_remediation_simulator.html), [`wave2_executive_roadmap.md`](validation-reports/wave2_executive_roadmap.md), [`wave2_decision_dossier.md`](validation-reports/wave2_decision_dossier.md), [`wave1_to_wave2_diff.md`](validation-reports/wave1_to_wave2_diff.md), [`qbr_simulation_clear_kev.md`](validation-reports/qbr_simulation_clear_kev.md), [`sanitized_metrics_summary.json`](validation-reports/sanitized_metrics_summary.json)) |
| [`v22-accuracy-and-scale-reports/`](v22-accuracy-and-scale-reports/README.md) | `v2.2.0` accuracy, per-source parser/CMDB, 15-service closed-loop fleet, and 1M-finding scaling validation pack ([`README.md`](v22-accuracy-and-scale-reports/README.md), [`accuracy_validation_report.md`](v22-accuracy-and-scale-reports/accuracy_validation_report.md), [`per_source_benchmark_report.md`](v22-accuracy-and-scale-reports/per_source_benchmark_report.md), [`operational_closed_loop_simulation_report.md`](v22-accuracy-and-scale-reports/operational_closed_loop_simulation_report.md), [`lifecycle_scaling_benchmark_report.md`](v22-accuracy-and-scale-reports/lifecycle_scaling_benchmark_report.md), [`sanitized_v22_benchmark_summary.json`](v22-accuracy-and-scale-reports/sanitized_v22_benchmark_summary.json)) |
| [`ci/github-actions-trivy-vpp.yml`](ci/github-actions-trivy-vpp.yml) | Hardened `v2.2.0` GitHub Actions Trivy SARIF starter template (40-char SHA-pinned actions, `aquasec/trivy:0.69.3@sha256:...`, root `permissions: {}`, `persist-credentials: false`, `assets.d/`/`decisions.d/` auto-detection, fork-PR Step Summary fallback, symlink-safe PR comment, and `vpp diff --fail-on stale-assumption`) |
| [`ci/gitlab-ci-trivy-vpp.yml`](ci/gitlab-ci-trivy-vpp.yml) | Hardened `v2.2.0` GitLab CI Trivy SARIF starter template (digest-pinned `aquasec/trivy:0.69.3@sha256:...` and `python:3.12-slim@sha256:...`, `assets.d/`/`decisions.d/` auto-detection, MR `policy: pull` `.vpp.db` cache isolation, `vpp verify`, `vpp export`, and `vpp diff`) |
| [`ci/github-actions-vpp-closed-loop-gitops.yml`](ci/github-actions-vpp-closed-loop-gitops.yml) | Hardened `v2.2.0` GitHub Actions closed-loop GitOps template (40-char SHA-pinned actions, `aquasec/trivy:0.69.3@sha256:...`, root `permissions: {}`, `persist-credentials: false`, `scans/` multi-source + `vex/` + `assets.d/`/`decisions.d/` auto-detection, Shadow-IT audit, `RemediationHandoff@1.0` export, `--verify-handoff --fail-on handoff-unverified`, fork-PR Step Summary fallback, and symlink-safe PR comment) |
| [`ci/gitlab-ci-vpp-closed-loop-gitops.yml`](ci/gitlab-ci-vpp-closed-loop-gitops.yml) | Hardened `v2.2.0` GitLab CI closed-loop GitOps template (digest-pinned `aquasec/trivy:0.69.3@sha256:...` and `python:3.12-slim@sha256:...`, MR `policy: pull` cache isolation, `scans/` + `vex/` + `assets.d/`/`decisions.d/` auto-detection, Shadow-IT audit, `RemediationHandoff@1.0` export, and `--verify-handoff --fail-on handoff-unverified`) |
| [`workflows/mssp-assessment.sh`](workflows/mssp-assessment.sh) | Consultant/MSSP multi-scanner (`nessus` + `trivy` + `nuclei` + `--nmap`) engagement → Dossier + Executive Roadmap + `RunManifest` → `vpp verify` → re-test diff |
| [`workflows/airgapped-sync-and-scan.sh`](workflows/airgapped-sync-and-scan.sh) | Connected staging `vpp intel sync` + HMAC verification (`VP_FEED_CACHE_HMAC_KEY`, `VP_SQLITE_HMAC_KEY`) → bundle transfer → offline `--portable --enforce-root-read` scan & verify |
| [`workflows/scheduled-kev-drift-check.sh`](workflows/scheduled-kev-drift-check.sh) | Scheduled `vpp intel sync` + `vpp diff --re-enrich --fail-on stale-assumption` (when `SCAN_FILES` is empty) handling exit codes `0`/`1`/`2` and optional signed `--webhook-endpoint` (`VP_WEBHOOK_HMAC_KEY`) |
| Root [`../Dockerfile`](../Dockerfile) | Source-built multi-stage `python:3.12-slim` portable container (`uid=10001`, `--read-only` compatible; powers `ghcr.io/qt-ashley/vulnparse-pin`) |
| [`deploy/Dockerfile`](deploy/Dockerfile) | Standalone PyPI / offline-wheelhouse `python:3.12-slim` container (`uid=10001`, `--read-only` rootfs compatible); uses hash-locked [`deploy/requirements-runtime.txt`](deploy/requirements-runtime.txt) and requires `--build-arg VPP_PYPI_SHA256=<64-hex>` for fail-closed wheel verification |
| [`deploy/docker-compose.yml`](deploy/docker-compose.yml) | Non-root Compose stack (`vpp-scan`, `vpp-drift`, interactive `vpp-ui` profile) |
| [`deploy/k8s-cronjob-vpp-drift.yaml`](deploy/k8s-cronjob-vpp-drift.yaml) | Hardened Kubernetes `CronJob` + `PVC` + `Secret` for daily KEV/EPSS drift checks |
| [`deploy/systemd/vpp-drift.service`](deploy/systemd/vpp-drift.service) | Hardened `systemd` oneshot service (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `UMask=0077`) |
| [`deploy/systemd/vpp-drift.timer`](deploy/systemd/vpp-drift.timer) | Daily `systemd` timer for `vpp-drift.service` |

## v2.2.0 Interactive, GitOps & Closed-Loop Quick Recipes

In addition to the CI pipelines and workflow scripts above, `v2.2.0` adds automated CISA BOD 26-04 3-day forensic triage (`vpp triage`), closed-loop remediation handoffs, zero-server GitOps overlay directories (`assets.d/` and `decisions.d/`), OCSF cloud ingestion, native VEX governance, and enterprise CMDB compilers:

- **BOD 26-04 3-Day Forensic Triage (`vpp triage`):** Route active 3-day findings to CISA 6-step playbooks, collect read-only host artifacts, pack and seal a `TriageEvidenceManifest@1.0` bundle, and verify integrity before patching or deferring.

```bash
# 1. Generate a forensic triage kit for 3-day findings in .vpp.db
vpp triage plan --db .vpp.db --output-dir out/triage-kit

# 2. Analyze collected artifacts and seal a deterministic .tar.gz evidence bundle
vpp triage pack --plan out/triage-kit/triage_plan.json --artifacts-dir collected/ \
  --archive out/evidence-bundle.tar.gz --db .vpp.db

# 3. Verify bundle integrity and attest VERIFIED status in .vpp.db
vpp triage verify out/evidence-bundle.tar.gz --db .vpp.db
```

- **Closed-loop remediation handoffs (`vpp export` + `vpp diff --verify-handoff`):** Package ranked `Remediation@1.0` actions into a signed `RemediationHandoff@1.0` PR bundle, apply patches, and verify closure (`VERIFIED_CLOSED`) in CI (ready-to-copy templates: [`ci/github-actions-vpp-closed-loop-gitops.yml`](ci/github-actions-vpp-closed-loop-gitops.yml) and [`ci/gitlab-ci-vpp-closed-loop-gitops.yml`](ci/gitlab-ci-vpp-closed-loop-gitops.yml)).

```bash
# Export an Agent-PR bundle targeting all CISA KEV findings
vpp export --db .vpp.db --format agent-pr-bundle --goal clear-kev -o out/handoff-bundle

# After patching and ingesting Wave 2 scans, verify closure and fail CI if unverified or regressed
vpp diff --db .vpp.db --base wave1 --target wave2 \
  --verify-handoff out/handoff-bundle/handoff.json \
  --fail-on handoff-unverified
```

- **Zero-server GitOps overlays & PR fragments (`assets.d/` & `decisions.d/`):** Pass overlay directories to `--assets` / `--decisions`, and emit standalone reviewable waiver fragments without mutating DuckDB.

```bash
# Scan using lexicographically merged GitOps overlay directories + OpenVEX/CycloneDX VEX
vpp scan scans/*.sarif cloud_ocsf.json.gz --assets assets.d/ --decisions decisions.d/ --vex app.openvex.json --db .vpp.db

# Generate a schema-validated YAML fragment inside decisions.d/ for PR review (zero DB writes)
vpp defer --asset "internal-app-*" --id CVE-2023-38545 --status deferred \
  --rationale "Reverse proxy mitigation active" --owner "platform-sec" \
  --expires 2027-06-01 --in-kev false --max-epss 0.25 --fragment-dir decisions.d/
```

- **Compile & audit asset inventory (`vpp assets`):** Turn cloud or CMDB exports across all 11 supported compilers (`netbox-json`, `netbox-csv`, `aws-ec2`, `gcp-compute`, `azure-vm`, `servicenow-json`, `qualys-asset-xml`, `qualys-asset-json`, `crowdstrike-hosts-json`, `csv`, `nmap-xml`, or `--source auto`) into validated rules, spot Shadow IT hosts, and bootstrap stubs.

```bash
# Compile a ServiceNow CMDB or AWS EC2 export into assets.yaml
vpp assets compile servicenow_ci.json --source servicenow-json --merge assets.yaml -o assets.yaml

# Audit .vpp.db against assets.d/ and fail CI if shadow assets exist
vpp assets audit --db .vpp.db --assets assets.d/ --fail-on shadow --output-md inventory_audit.md

# Bootstrap shadow asset stubs and merge into an existing assets.yaml
vpp assets bootstrap --db .vpp.db --merge assets.yaml -o assets.yaml
```

- **What-if remediation & QBR exports (`vpp simulate` / `vpp export --format simulator-html`):** Test how many KEVs, P1 findings, or risk points disappear if you apply the top patches, and export a standalone offline HTML simulator for stakeholders.

```bash
# Simulate the top 3 minimum-patch remediation actions
vpp simulate --db .vpp.db --top 3

# Find the minimal actions needed to clear all CISA KEV findings and export QBR + HTML reports
vpp simulate --db .vpp.db --goal clear-kev --output-md qbr_outbrief.md --output-html simulator.html

# Export the standalone offline simulator directly from an existing workspace
vpp export --db .vpp.db --format simulator-html -o simulator.html
```

- **Local browser workbench (`vpp gui` / `vpp demo --gui`):** Explore findings, score traces, Pre-KEV signals, Shadow IT, Handoff Builder, Copy GitOps Fragment YAML, the What-If Simulator, and Tab **8. Forensic Triage** in a zero-CDN local browser UI (read-only by default).

```bash
# Try the 100% offline bundled demo and open the local browser workbench
vpp demo --gui

# Open an existing workspace in read-only mode
vpp gui --db .vpp.db --assets assets.d/ --decisions decisions.d/

# Enable write-gated deferral recording, Handoff Builder persistence, and Shadow-IT Quick-Tag
vpp gui --db .vpp.db --allow-write --assets assets.d/ --decisions decisions.d/
```

## Operational Caveats

- **Sealed `RunManifest` Digest in `dossier.html`:** Single-pass `vpp scan --output-dossier ... --output-runmanifest ...` writes `dossier.html` before `RunManifest` computes `output_hashes` (preventing a circular SHA-256 self-hash), so inline dossiers display `Pending post-export RunManifest seal (see runmanifest.json)`. Run `vpp export --db .vpp.db --format dossier-html -o out/dossier.html` afterwards to embed the sealed `sha256:...` digest.
- **`--enforce-root-read` with `$PWD` Scans:** Always pair `--enforce-root-read` with `--portable` (`-P`) when scanning files under `$PWD` (as shown in `workflows/airgapped-sync-and-scan.sh`); without `--portable`, `root_dir` defaults to the OS user data directory and `$PWD` reads are rejected.
- **Scheduled Drift Checks (`--re-enrich`):** When `SCAN_FILES` is empty, `vpp diff --db .vpp.db --decisions decisions.yaml --re-enrich --fail-on stale-assumption` re-evaluates local KEV/EPSS/NVD caches in both 1-run and multi-run workspaces without mutating frozen historical `runs` rows.
- **Signed Webhooks (`--webhook-endpoint` / `--webhook-url`):** Delivery requires `VP_WEBHOOK_HMAC_KEY` (or `--handoff-hmac-env` for handoffs), blocks non-global/private IPs via pinned-IP HTTPS, excludes validly deferred/accepted/mitigated findings, and logs hash-chained reason codes in `ledger_events`.

## Related Documentation

- [BOD 26-04 Forensic Triage Tutorial](../documentation/docs/BOD%2026-04%20Forensic%20Triage%20Tutorial.md)
- [Remediation Handoff and GitOps Workflows](../documentation/docs/Remediation%20Handoff%20and%20GitOps%20Workflows.md)
- [Accuracy and Validation Benchmarks](../documentation/docs/Accuracy%20and%20Validation%20Benchmarks.md)
- [Operational Validation Case Study](../documentation/docs/Operational_Validation_Case_Study.md)
- [Workflow Examples](../documentation/docs/Workflow%20Examples.md)
- [Deployment Options](../documentation/docs/Deployment%20Options.md)
- [Usage Guide](../documentation/docs/Usage.md)
- [Security Features](../documentation/docs/Security%20Features.md)
