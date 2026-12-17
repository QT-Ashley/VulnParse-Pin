# ML Calibration and Benchmarks

VulnParse-Pin **v2.2.0** provides **Explainable Offline ML** across three signed, sub-200 KB distilled core models under `src/vulnparse_pin/resources/models/`:

- **`aci_v3_core` (`ACI@3.0`):** Calibrated 9-label linear text + structured-tag + numeric-primitive classifier predicting attack capabilities and false-positive negation cues, emitting signed top-K per-feature attributions inside `score_trace["ml_aci"]`.
- **`pre_kev_v1_core` (`Pre-KEV@1.0`):** Calibrated logistic + Platt-scaled breakout predictor consuming 7-day / 30-day EPSS deltas, trailing log-odds OLS velocity slope (`epss_slope`), CVSS normalization, and exploit-momentum signals.
- **`triage_archetype_v1_core` (`TriageArchetype@1.0`):** Calibrated 7-class playbook archetype classifier (`windows_iis_web_rce`, `linux_service_container_privesc`, `edge_appliance_fortios`, `edge_appliance_panos`, `edge_appliance_ivanti`, `windows_os_baseline`, `linux_os_baseline`) routing BOD 26-04 3-day findings to `TriagePlaybook@1.0` collector kits (`vpp triage plan --ml-mode active`, confidence threshold `0.65`).

For governance rules and cryptographic invariants (`off` / `shadow` / `active`, `VP_MODEL_HMAC_KEY`, `RunManifest` `ml_governance`), see [ADR-0004: Explainable Offline ML Seam](adr/ADR-0004-explainable-offline-ml.md). For the full `v2.2.0` 4-layer accuracy scorecard—including strict no-lookahead temporal backtesting (`cutoff_year=2025`, **`46.03%` alert-volume reduction at 80% recall** vs. `CVSS >= 7.0`, `roc_auc: 1.0`, `pr_auc: 1.0`, `ECE 0.037274`/`0.040083`) and the `1,000,000`-finding lifecycle benchmark—see [Accuracy and Validation Benchmarks](Accuracy%20and%20Validation%20Benchmarks.md).

---

## Measured Scorecard (`benchmarks/ml/scorecard.json`)

Evaluated reproducibly offline via `benchmarks/ml/train_models.py` using stratified deterministic train / calibration / holdout evaluation splits and Platt probability scaling (`src/vulnparse_pin/ml/calibration.py`):

### Model Artifact Inventory

| Model ID | Version | Artifact Path | Size (Bytes) | SHA-256 Digest |
| :--- | :---: | :--- | ---: | :--- |
| `aci_v3_core` | `3.0.0` | `src/vulnparse_pin/resources/models/aci_v3_core.json` | `116,257` | `sha256:93db4f760245654877454eeb2a9545d478768b7b70c73c7ea2ec096f623cafae` |
| `pre_kev_v1_core` | `1.0.0` | `src/vulnparse_pin/resources/models/pre_kev_v1_core.json` | `9,858` | `sha256:e93becc88432de8c3c2dbba22870bad5a2fb30b909d73407f9aaf23700fff785` |
| `triage_archetype_v1_core` | `1.0.0` | `src/vulnparse_pin/resources/models/triage_archetype_v1_core.json` | `70,831` | `sha256:c02017697de3be0a210b4f60b38504148c1041fc2f2deac2c04e54c2371da863` |

Both artifacts stay well under the `2 MiB` (`2,097,152` bytes) fail-closed core model cap (`MAX_MODEL_ARTIFACT_BYTES`) and ship paired with `.sig.json` verification manifests.

### Aggregate Evaluation Metrics

| Model | Train | Calibration | Eval Holdout | ROC-AUC | PR-AUC | Brier Score | ECE (10-bin) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `aci_v3_core` (Macro) | `498` | `124` | `206` | `0.999946` | `0.99991` | `0.005091` | `0.022749` |
| `pre_kev_v1_core` (`pre_kev`) | `436` | `109` | `182` | `1.0` | `1.0` | `0.001426` | `0.02897` |

> [!NOTE]
> These reference metrics are measured on the reproducible offline corpus holdout split under `benchmarks/ml/corpus/` (`corpus_mode: "offline"`, `corpus_manifest_sha256: 3032bc00be8619c7ea42e96e82c81250c364d34fdaf4cf34139153e37ee1366b`, harvested via `benchmarks/ml/harvest_corpus.py`, `training_backend: pure_python`, `73` positive / `109` negative Pre-KEV holdout samples). Because real-world scanner phrasing and historical EPSS distributions vary across organizations, treat the bundled scorecard as a reproducible calibration baseline and re-evaluate against your own labeled corpus using `vpp ml eval` / `vpp ml calibrate`.

### `aci_v3_core` Per-Label Breakdown (`eval_samples = 206`)

| Capability Label | Positives | Negatives | ROC-AUC | PR-AUC | Brier Score | ECE |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `auth_bypass` | `28` | `178` | `1.0` | `1.0` | `0.002349` | `0.019014` |
| `command_execution` | `26` | `180` | `1.0` | `1.0` | `0.006407` | `0.025242` |
| `deserialization` | `14` | `192` | `1.0` | `1.0` | `0.00245` | `0.014713` |
| `initial_access` | `85` | `121` | `0.999514` | `0.999193` | `0.01996` | `0.046879` |
| `negated_false_positive` | `50` | `156` | `1.0` | `1.0` | `0.002313` | `0.0239` |
| `privilege_escalation` | `16` | `190` | `1.0` | `1.0` | `0.001733` | `0.014196` |
| `remote_execution` | `55` | `151` | `1.0` | `1.0` | `0.009216` | `0.035202` |
| `sql_injection` | `13` | `193` | `1.0` | `1.0` | `0.000743` | `0.013682` |
| `ssrf` | `14` | `192` | `1.0` | `1.0` | `0.000646` | `0.011912` |

### `triage_archetype_v1_core` Evaluation (`7` Playbook Archetype Labels)

`triage_archetype_v1_core` (`src/vulnparse_pin/ml/triage_archetype.py`) routes BOD 26-04 3-day findings across `7` playbook archetypes (`windows_iis_web_rce`, `linux_service_container_privesc`, `edge_appliance_fortios`, `edge_appliance_panos`, `edge_appliance_ivanti`, `windows_os_baseline`, `linux_os_baseline`):

- **Held-out Accuracy:** `0.9643`
- **Macro ROC-AUC:** `0.9985`
- **Out-of-Distribution (OOD) Refusal:** `11/11` OOD probes refused cleanly (falling back to deterministic OS baseline playbooks in `router.py` when confidence is below `0.65`)

### Shipped Reference Corpus (`src/vulnparse_pin/resources/models/corpus/`)

To let operators verify model behavior and calibration offline without assembling external datasets first, VulnParse-Pin bundles a compact verified reference corpus inside `src/vulnparse_pin/resources/models/corpus/` (`src/vulnparse_pin/ml/corpus.py`):

- **Total Size Budget:** `SHIPPED_CORPUS_FILES` (`aci` + `pre_kev` + `corpus_manifest.json`) totals `170,889` bytes; together with the optional shipped corpus `triage_archetype_reference.jsonl` (`168` records, `64,727` bytes), the total shipped corpus directory is `235,616` bytes (strictly under the `250 KiB` / `256,000`-byte `MAX_SHIPPED_CORPUS_BYTES` cap).
- **Contents:** `110` ACI capability reference records (`aci_reference.jsonl`, `103,711` bytes), `96` Pre-KEV reference records (`pre_kev_reference.jsonl`, `65,398` bytes; `48` positive / `48` negative), and `168` Triage Archetype reference records (`triage_archetype_reference.jsonl`, `64,727` bytes).
- **Manifest Verification:** Verified fail-closed against `corpus_manifest.json` (SHA-256 `10bdac303dc7d8b412d80129cde96552c718c25987604d4817dc53e96f9b1141`), enforcing regular non-symlink/non-world-writable files, exact byte counts, and sanitized feature namespaces.

---

## Runtime Architecture & Precedence Guarantees

1. **Signature-Level Caching & Vectorized Batching (`src/vulnparse_pin/ml/distilled.py`)**:
   - `DistilledLinearModel.score_signatures_batch()` deduplicates unique scanner/advisory signatures and pre-indexes n-gram bigrams so `10,000` distinct signatures evaluate in `< 50 ms` without external numerical libraries.
2. **Explainable Top-K Attributions (`src/vulnparse_pin/ml/aci_model.py`)**:
   - Returns per-feature signed linear contributions (`top_k_attributions`, default `5`) inside `score_trace["ml_aci"]["ml_attributions"]` alongside `ml_capabilities`, `ml_confidence`, `applied_uplift`, and `negated_guarded`.
3. **Hard Guardrails (`src/vulnparse_pin/core/passes/Scoring/scoringPass.py`)**:
   - **`shadow` mode (default):** `applied_uplift = 0.0` (zero change to `v2.0.x` numeric scores or tiers) while capturing full ML attributions and Pre-KEV momentum.
   - **`active` mode:** Applies bounded uplift up to `ml.max_aci_uplift` (`1.25` default) only when `negated_false_positive < 0.50` and max offensive capability probability `>= 0.60`.
   - **`static_sast_p1_cap`, CISA KEV `P1`, and `BOD 26-04` SSVC rules strictly take precedence over ML adjustments.**

---

## Enterprise Calibration & Training Workflow (`vpp ml`)

Inspect bundled models, active runtime mode (`off` / `shadow` / `active`), `shipped_corpus` telemetry, and signature health:

```bash
vpp ml status --json
```

Evaluate a bundled or custom model against the shipped reference corpus or your organization's labeled JSON/JSONL corpus:

```bash
# Built-in verified reference corpus
vpp ml eval --model aci --corpus shipped --json
vpp ml eval --model triage_archetype --corpus shipped --json

# Custom labeled JSON/JSONL holdout file
vpp ml eval --model aci --corpus holdout_aci.jsonl --json
```

Recalibrate Platt scaling (`fit_platt_scaler` / `calibrate_ml_model`) on local historical labels and emit a signed model artifact:

```bash
vpp ml calibrate --model pre_kev --corpus pre_kev_cal.jsonl --output custom_pre_kev.json --json
```

Train a new signed `pre_kev_breakout` or `aci_capabilities` model offline:

```bash
vpp ml train --task pre_kev_breakout --corpus pre_kev_train.jsonl --output custom_pre_kev.json --json
```

Re-score or evaluate a scan in active ML mode after validating calibration metrics (`ECE` and `Brier Score`):

```bash
vpp demo --no-ui --ml-mode active --output-dir out_active
```

When distributing custom signed models to air-gapped enclaves, set `VP_MODEL_HMAC_KEY` during signing and runtime verification so tampered artifacts or unverified `.sig.json` sidecars fail closed with `ModelIntegrityError`.

---

## Quarterly CI ML Refresh

To keep bundled weights current against emerging threat phrasing and EPSS momentum without compromising determinism or supply-chain security, VulnParse-Pin automates quarterly corpus harvesting and retraining across both GitHub Actions and self-hosted GitLab CI:

- **GitHub Actions (`.github/workflows/ml-quarterly-retrain.yml`):** Runs on schedule (`0 7 1 1,4,7,10 *`) or manual `workflow_dispatch`.
- **GitLab CI (`.gitlab-ci.yml`, `ml:quarterly-harvest-train` in `ml-refresh`):** Runs on scheduled triggers when `VPP_QUARTERLY_ML_REFRESH == "true"`, or manually on `main` and `release/*` branches.
- **Harvested Public Feeds (`benchmarks/ml/harvest_corpus.py --online`):** Pulls **CISA KEV**, **FIRST EPSS** (current API plus historical pre-KEV `.csv.gz` snapshots), **NVD 2.0** (`.json.gz` verified against `.meta` SHA-256), and **Exploit-DB CSV** over HTTPS with strict host allowlisting, DNS/SSRF validation, and streaming size/expansion guards.
- **Deterministic Retraining & Gates (`benchmarks/ml/train_models.py`):** Rebuilds `aci_v3_core.json`, `pre_kev_v1_core.json`, and `benchmarks/ml/scorecard.json` using the pure-Python trainer, enforcing hard quality regression gates, `< 200 KB` core model caps, `250 KiB` shipped-corpus caps, `0o644` packaged permissions, `scripts/generate_validation_showcase.py`, `scripts/check_release_drift.py`, and the full `pytest` suite.
- **Automated PR / MR Submission:**
  - **GitHub:** Stages allowlisted ML/showcase outputs via a two-job least-privilege split and opens or updates a PR on `chore/ml-quarterly-refresh` (requires repository setting **"Allow GitHub Actions to create and approve pull requests"** enabled under *Settings -> Actions -> General*).
  - **GitLab:** Pushes `chore/ml-quarterly-refresh` and opens or updates a Merge Request when `$GITLAB_ML_MR_TOKEN` is configured (skipping MR creation cleanly while retaining artifacts if unset).
