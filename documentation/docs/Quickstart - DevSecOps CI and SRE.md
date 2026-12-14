# 5-Minute Quickstart: DevSecOps, CI & SRE

Collapse noisy container, SAST, and cloud scanner floods into deterministic CI/CD gates, zero-conflict GitOps policy overlays, prompt-sanitized coding-agent patch bundles, and mathematically verified PR closure.

**Who this is for:** DevSecOps engineers, AppSec teams, platform engineers, and SREs embedding vulnerability triage into GitHub Actions, GitLab CI, pull requests, and AI coding-agent workflows.

**What you'll have in 5 minutes:**

- Conflict-free GitOps directories (`assets.d/` and `decisions.d/`) checked into version control.
- Multi-scanner SARIF + Cloud OCSF ingestion with fail-closed OpenVEX/CycloneDX VEX governance.
- A prompt-sanitized `RemediationHandoff@1.0` `agent-pr-bundle` (and optional least-privilege `vpp mcp` setup).
- Deterministic CI regression, stale-waiver, and post-patch verification gates (`vpp diff --fail-on`, `exit 2` on failure).

---

## Minute 1 — Set Up Conflict-Free GitOps Overlays (`assets.d/` & `decisions.d/`)

Instead of routing every service team through a single shared YAML file that triggers constant merge conflicts, create drop-in directories where each service or pull request owns its own YAML fragment:

```bash
mkdir -p assets.d decisions.d
```

Place service exposure rules (such as ingress/internet-facing status, criticality, and owner tags) in `assets.d/01-checkout.yaml`, `assets.d/02-payments.yaml`, and so on. `vpp` merges directory fragments in deterministic lexicographic order and **fails closed** if two fragments collide on the same rule or decision ID.

---

## Minute 2 — Ingest SARIF & Cloud OCSF With Fail-Closed VEX Governance

Fuse container/IaC scans (Trivy, Grype), SAST (Semgrep, OpenGrep, CodeQL), and compressed cloud security feeds (AWS Security Hub, Google SCC, Azure Defender OCSF `2002`/`2003`) in one offline pass—applying OpenVEX or CycloneDX VEX documents safely:

```bash
vpp scan trivy.sarif semgrep.sarif cloud_findings.ocsf.jsonl.gz \
  --assets assets.d/ \
  --decisions decisions.d/ \
  --vex app.openvex.json \
  --db .vpp.db \
  --run-id main-baseline \
  --output-dossier out/dossier
```

**Built-in DevSecOps safety rails:**

- **`VEX_CONFLICT_OVERRIDE`:** If a VEX statement claims `not_affected` for a CVE while active DAST/exploit evidence (such as Nuclei), CISA KEV status, or a BOD 26-04 P1 statutory override contradicts it, `vpp` refuses to silently suppress the finding and records the override in the audit ledger.
- **Static-SAST P1-Cap Guardrail:** Uncorroborated static code findings are capped below emergency P1 operational fire drills unless corroborated by live runtime/exploit evidence or high-confidence internet-facing CWE, ACI signal/chain, or rule-keyword criteria—preventing noisy SAST alerts from paging SREs at 3 a.m.

---

## Minute 3 — Export a Prompt-Sanitized PR Handoff Bundle (or Connect Scoped `vpp mcp`)

Package the exact minimum set of upgrades or container rebuilds into a cryptographically sealed `RemediationHandoff@1.0` bundle for your engineering team or coding agent:

```bash
vpp export --db .vpp.db \
  --run-id main-baseline \
  --format agent-pr-bundle \
  --goal clear-kev \
  --output out/handoff
```

This writes `PR_BRIEF.md`, `CHECKLIST.md`, `handoff.json`, and `SHA256SUMS` inside `out/handoff/`, with untrusted scanner text wrapped in `content_trust` prompt-injection sanitization boundaries (`vpp mcp` tool responses similarly include `_content_trust` metadata).

**Optional — Connect an IDE or AI Coding Agent via `vpp mcp`:**

```bash
# Read-only by default (safe policy-and-proof rail for IDE assistants)
vpp mcp --db .vpp.db --transport stdio

# Optional least-privilege write mode scoped strictly to handoffs inside the repo
vpp mcp --db .vpp.db --allow-write --mcp-scopes read,handoff \
  --decisions decisions.d/ --workspace-root .
```

---

## Minute 4 — Gate Pull Requests & Mathematically Verify Patch Closure

After a developer or coding agent opens a fix PR and CI scans the PR branch into `--run-id pr-head`, verify that the exact findings promised by `handoff.json` actually closed and render a clean Markdown PR comment:

```bash
vpp scan trivy_pr.sarif semgrep_pr.sarif \
  --assets assets.d/ \
  --decisions decisions.d/ \
  --vex app.openvex.json \
  --db .vpp.db \
  --run-id pr-head

vpp diff --db .vpp.db \
  --base main-baseline \
  --target pr-head \
  --decisions decisions.d/ \
  --verify-handoff out/handoff/handoff.json \
  --fail-on handoff-unverified \
  --output-pr-comment out/pr_comment.md
```

**Deterministic CI gate options (`vpp diff --fail-on`, exits `2` on violation):**

| `--fail-on` Value | When CI Fails (`exit 2`) |
| --- | --- |
| `handoff-unverified` | Any scoped finding in `--verify-handoff` remains open (`UNRESOLVED` / `PARTIALLY_CLOSED`), missing (`UNVERIFIED_ASSET_MISSING`), or regressed (`REGRESSED_OR_NEW_EXPOSURE`) instead of `VERIFIED_CLOSED` |
| `kev` | A new CISA KEV finding appears in the target run |
| `pre-kev` | A newly flagged Pre-KEV high-velocity breakout CVE appears |
| `stale-assumption` | An existing waiver in `decisions.d/` expired or its safety conditions (`--in-kev`, `--max-epss`) were violated |
| `p1` / `p2` | A new `P1` (or `P1`/`P2`) priority finding is introduced |
| `triage-unverified` | A BOD 26-04 3-day finding lacks a verified pre-patch forensic triage run |

*(Each `vpp diff` call evaluates one `--fail-on` condition; chain multiple `vpp diff` calls in CI if you want separate status checks for `kev`, `stale-assumption`, and `handoff-unverified`.)*

---

## Minute 5 — Issue Reviewable Waiver Fragments via Pull Request

When a service genuinely cannot upgrade immediately (for example, an upstream library fix is pending while an ingress policy mitigates exploitation), generate a standalone YAML fragment into `decisions.d/` without mutating `.vpp.db`:

```bash
vpp defer \
  --asset "checkout-*" \
  --id CVE-2025-1000 \
  --status deferred \
  --owner "sre-checkout" \
  --rationale "Blocked at Envoy ingress; upstream image rebuild scheduled" \
  --expires 2027-01-31 \
  --in-kev false \
  --max-epss 0.05 \
  --fragment-dir decisions.d/
```

Commit the generated YAML file in a normal pull request so AppSec or platform owners can code-review the expiration date, owner, and automated invalidation triggers alongside code changes.

---

## Ready-to-Copy CI Templates & Assistive-Guide Reminder

Start faster with the tested CI/CD pipeline templates included in this repository:

- [GitHub Actions — Trivy + `vpp` Gate](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-trivy-vpp.yml)
- [GitHub Actions — Closed-Loop GitOps Handoff & Verification](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/github-actions-vpp-closed-loop-gitops.yml)
- [GitLab CI — Trivy + `vpp` Gate](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-trivy-vpp.yml)
- [GitLab CI — Closed-Loop GitOps Handoff & Verification](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/examples/ci/gitlab-ci-vpp-closed-loop-gitops.yml)

**Customizing for your pipeline:** Tune `assets.d/`, `decisions.d/`, VEX policies, `--profile` (`default` vs. `bod-26-04`), and `--ml-mode` (`off`, `shadow`, `active`) to match each repository's risk bar.

> [!IMPORTANT]
> **Assistive Guide Only — Independent Validation Required:** VulnParse-Pin helps automate prioritization, PR handoffs, and regression checks, but it does **not** perform AST source-code call-graph reachability or eBPF kernel execution tracing, and a green CI gate is never a guarantee of absence of exploitable flaws. Always review generated PRs, run unit/integration tests, and validate VEX and waiver assumptions independently.

---

## Next Steps

- [Remediation Handoff and GitOps Workflows](Remediation%20Handoff%20and%20GitOps%20Workflows.md) — Complete guide to `assets.d/`, `decisions.d/`, optimistic concurrency (`--expected-sha256`), and `RemediationHandoff@1.0`
- [Workflow Examples](Workflow%20Examples.md) — End-to-end CI, OCSF cloud ingestion, VEX governance, and MCP recipes
- [Deployment Options](Deployment%20Options.md) — Read-only container (`--read-only`), Kubernetes `CronJob`, and `systemd` setups
- [Input Scan Schemas](Input_Scan_Schemas.md) — SARIF 2.1.0, OCSF `2002`/`2003`, OpenVEX, and CycloneDX VEX details
- [Known Limitations](Known%20Limitations.md) — Explicit reachability and static-analysis boundaries
