# VulnParse-Pin v2.1.2 Runnable Examples

Ready-to-use configuration files, CI pipelines, workflow scripts, and deployment manifests for **VulnParse-Pin (`vpp`)**. See [`../plugins/vpp-mcp/README.md`](../plugins/vpp-mcp/README.md) for the MCP server plugin configuration (`vpp mcp`).

## Directory Map

| Path | Purpose |
| --- | --- |
| [`configs/assets.example.yaml`](configs/assets.example.yaml) | Pattern-based asset inventory rules covering all 5 resolution tiers (`asset_id`/`aliases`, exact IP/hostname/URI/image/repo, longest-prefix CIDR, globs) |
| [`configs/decisions.example.yaml`](configs/decisions.example.yaml) | Triage deferrals, mitigations, and acceptances with `assumptions` predicates (`in_kev`, `max_epss`, `max_epss_percentile`, `internet_facing`, `max_cvss`, `expires_at`) |
| [`validation-reports/`](validation-reports/README.md) | Sanitized 6-scanner Wave 1 -> Wave 2 validation pack ([`executive_validation_report.md`](validation-reports/executive_validation_report.md), [`wave2_remediation_simulator.html`](validation-reports/wave2_remediation_simulator.html), [`wave2_executive_roadmap.md`](validation-reports/wave2_executive_roadmap.md), [`wave2_decision_dossier.md`](validation-reports/wave2_decision_dossier.md), [`wave1_to_wave2_diff.md`](validation-reports/wave1_to_wave2_diff.md), [`qbr_simulation_clear_kev.md`](validation-reports/qbr_simulation_clear_kev.md), [`sanitized_metrics_summary.json`](validation-reports/sanitized_metrics_summary.json)) |
| [`ci/github-actions-trivy-vpp.yml`](ci/github-actions-trivy-vpp.yml) | 3-minute GitHub Actions Trivy SARIF + `vpp scan` + `vpp verify` + `vpp diff --fail-on stale-assumption` PR gate |
| [`ci/gitlab-ci-trivy-vpp.yml`](ci/gitlab-ci-trivy-vpp.yml) | GitLab CI Trivy SARIF + `vpp scan` + `vpp verify` + `vpp export` + `vpp diff` pipeline |
| [`workflows/mssp-assessment.sh`](workflows/mssp-assessment.sh) | Consultant/MSSP multi-scanner (`nessus` + `trivy` + `nuclei` + `--nmap`) engagement → Dossier + Executive Roadmap + `RunManifest` → `vpp verify` → re-test diff |
| [`workflows/airgapped-sync-and-scan.sh`](workflows/airgapped-sync-and-scan.sh) | Connected staging `vpp intel sync` + HMAC verification (`VP_FEED_CACHE_HMAC_KEY`, `VP_SQLITE_HMAC_KEY`) → bundle transfer → offline `--portable --enforce-root-read` scan & verify |
| [`workflows/scheduled-kev-drift-check.sh`](workflows/scheduled-kev-drift-check.sh) | Scheduled `vpp intel sync` + `vpp diff --re-enrich --fail-on stale-assumption` (when `SCAN_FILES` is empty) handling exit codes `0`/`1`/`2` and optional signed `--webhook-endpoint` (`VP_WEBHOOK_HMAC_KEY`) |
| Root [`../Dockerfile`](../Dockerfile) | Source-built multi-stage `python:3.12-slim` portable container (`uid=10001`, `--read-only` compatible; powers `ghcr.io/qt-ashley/vulnparse-pin`) |
| [`deploy/Dockerfile`](deploy/Dockerfile) | Standalone PyPI / offline-wheelhouse `python:3.12-slim` container (`uid=10001`, `--read-only` rootfs compatible); uses hash-locked [`deploy/requirements-runtime.txt`](deploy/requirements-runtime.txt) and requires `--build-arg VPP_PYPI_SHA256=<64-hex>` for fail-closed wheel verification |
| [`deploy/docker-compose.yml`](deploy/docker-compose.yml) | Non-root Compose stack (`vpp-scan`, `vpp-drift`, interactive `vpp-ui` profile) |
| [`deploy/k8s-cronjob-vpp-drift.yaml`](deploy/k8s-cronjob-vpp-drift.yaml) | Hardened Kubernetes `CronJob` + `PVC` + `Secret` for daily KEV/EPSS drift checks |
| [`deploy/systemd/vpp-drift.service`](deploy/systemd/vpp-drift.service) | Hardened `systemd` oneshot service (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `UMask=0077`) |
| [`deploy/systemd/vpp-drift.timer`](deploy/systemd/vpp-drift.timer) | Daily `systemd` timer for `vpp-drift.service` |

## v2.1.2 Interactive & Automation Quick Recipes

In addition to the CI pipelines and workflow scripts above, v2.1.2 includes offline asset compilation, counterfactual remediation simulation, and a zero-dependency browser workbench:

- **Compile & audit asset inventory (`vpp assets`):** Turn cloud or CMDB exports into a validated `assets.yaml`, spot unmanaged Shadow IT hosts in `.vpp.db`, and bootstrap stubs for missing assets.

```bash
# Compile an AWS EC2 export into assets.yaml
vpp assets compile ec2-instances.json --source aws-ec2 -o assets.yaml

# Audit .vpp.db against assets.yaml and fail CI if shadow assets exist
vpp assets audit --db .vpp.db --assets assets.yaml --fail-on shadow --output-md inventory_audit.md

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

- **Local browser workbench (`vpp gui` / `vpp demo --gui`):** Explore findings, score traces, Pre-KEV signals, Shadow IT, and the What-If Simulator in a zero-CDN local browser UI (read-only by default).

```bash
# Try the 100% offline bundled demo and open the local browser workbench
vpp demo --gui

# Open an existing workspace in read-only mode
vpp gui --db .vpp.db

# Enable write-gated deferral recording and Shadow-IT promotion modals
vpp gui --db .vpp.db --allow-write --assets assets.yaml --decisions decisions.yaml
```

## Operational Caveats

- **Sealed `RunManifest` Digest in `dossier.html`:** Single-pass `vpp scan --output-dossier ... --output-runmanifest ...` writes `dossier.html` before `RunManifest` computes `output_hashes` (preventing a circular SHA-256 self-hash), so inline dossiers display `Pending post-export RunManifest seal (see runmanifest.json)`. Run `vpp export --db .vpp.db --format dossier-html -o out/dossier.html` afterwards to embed the sealed `sha256:...` digest.
- **`--enforce-root-read` with `$PWD` Scans:** Always pair `--enforce-root-read` with `--portable` (`-P`) when scanning files under `$PWD` (as shown in `workflows/airgapped-sync-and-scan.sh`); without `--portable`, `root_dir` defaults to the OS user data directory and `$PWD` reads are rejected.
- **Scheduled Drift Checks (`--re-enrich`):** When `SCAN_FILES` is empty, `vpp diff --db .vpp.db --decisions decisions.yaml --re-enrich --fail-on stale-assumption` re-evaluates local KEV/EPSS/NVD caches in both 1-run and multi-run workspaces without mutating frozen historical `runs` rows.
- **Signed Webhooks (`--webhook-endpoint`):** Delivery requires `VP_WEBHOOK_HMAC_KEY` to be set (failing closed if missing/invalid), excludes validly deferred/accepted/mitigated findings, and logs a hash-chained `WEBHOOK_EMIT_SUCCEEDED` (or `WEBHOOK_EMIT_SPOOLED_FOR_RETRY` / `WEBHOOK_EMIT_FAILED`) reason code in `ledger_events`.

## Related Documentation

- [Operational Validation Case Study](../documentation/docs/Operational_Validation_Case_Study.md)
- [Workflow Examples](../documentation/docs/Workflow%20Examples.md)
- [Deployment Options](../documentation/docs/Deployment%20Options.md)
- [Usage Guide](../documentation/docs/Usage.md)
- [Security Features](../documentation/docs/Security%20Features.md)
