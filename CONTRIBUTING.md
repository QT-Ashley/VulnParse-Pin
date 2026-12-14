# Contributing to VulnParse-Pin

Thanks for contributing to VulnParse-Pin (`vpp`).

Starting with **v2.0.0**, VulnParse-Pin is licensed under the **Apache License, Version 2.0** (`Apache-2.0`). All new contributions are accepted under `Apache-2.0` (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)). Historical `v1.0.0–v1.2.2` releases remain under `AGPL-3.0-or-later`.

This project prioritizes:

- Secure-by-default, fail-closed behavior across filesystem I/O, parsing, enrichment, ML artifact loading, and local HTTP servers
- Deterministic, explainable outputs (`Scoring@3.0`, `ACI@2.0`, `ACI@3.0`, `Triage@2.0`, `Remediation@1.0`, `TopN@2.0`, `Summary@2.0`, `RunManifest` v2)
- Explicit contracts for parser, pass, storage, CLI, and schema behavior
- Zero copyleft runtime dependencies (`Apache-2.0` clean-room runtime stack)

## Development Setup

1. Fork and clone the repository.
2. Create and activate a virtual environment (Python **3.11+**):

   ```bash
   python -m venv .venv
   # Linux / macOS:
   source .venv/bin/activate
   # Windows PowerShell:
   # .venv\Scripts\Activate.ps1
   # Windows cmd.exe:
   # .venv\Scripts\activate.bat
   ```

3. Install the editable package with dev, TUI, MCP, and SBOM extras:

   ```bash
   pip install -e ".[dev,ui,mcp,sbom]"
   ```

   For minimal headless CI/core development without Textual UI or SBOM tooling:

   ```bash
   pip install -e ".[dev]"
   ```

## License & SPDX Header Requirements

All new or modified Python source, script, test, and benchmark files under `src/`, `scripts/`, `tests/`, `packaging/`, `fuzz/`, and `benchmarks/` must carry the Apache-2.0 SPDX header at the top of the file:

```python
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley
```

Do **not** introduce copyleft (`GPL`, `AGPL`, `LGPL`) Python dependencies into `pyproject.toml`. CI verifies `Apache-2.0` license and SPDX compliance on every push and pull/merge request.

## SSDLC Engineering Standards & Code Requirements

VulnParse-Pin follows a gated **Secure Software Development Lifecycle (SSDLC)** bar for every code, packaging, workflow, and documentation change. Contributors should treat these requirements as non-negotiable acceptance criteria rather than optional nice-to-haves.

### 1. Security & Fail-Closed Invariants

- **Filesystem & Path Safety:** Route untrusted or user-supplied file I/O through `PermFileHandler` (`src/vulnparse_pin/io/pfhandler.py`), rejecting symlink traversal, symlink loops (`ELOOP`), FIFOs, and device nodes by default. On macOS (`darwin`), only Apple's three root-owned Signed System Volume symlinks (`/var`, `/tmp`, `/etc`) are permitted at depth 1.
- **Least-Privilege Permissions:** Keep runtime databases (`.vpp.db`), SQLite threat-intel caches, `.sig.json` signature files, webhook spools, and atomic config/YAML writes at strict **`0o600`** POSIX permissions. Keep committed/packaged static assets (JSON schemas, model artifacts, reference corpora, lockfiles, templates) readable at **`0o644`** so non-root container users (`uid 10001`) can load them cleanly.
- **Parser & Archive Hardening:** Use `lxml` via `src/vulnparse_pin/parsers/_xml_security.py` for XML (never `defusedxml` or `xml.etree` on untrusted XML), enforce streaming/bounded reads (`--allow-large` up to 50 GiB), guard JSON/SARIF nesting depth (`<= 512`), reject non-finite numbers (`NaN`/`Infinity`) and `bool`-as-numeric confusion, cap decompressed bytes and expansion ratios against ZIP/gzip bombs, and sanitize spreadsheet formulas in CSV exports.
- **Network, Offline & Local Server Isolation:** Enforce strict `--offline` isolation (zero outbound network calls and fail-closed rejection of HTTP/HTTPS override URLs). Online feed/harvester paths must enforce HTTPS-only URLs, prevent redirect header leakage and private/loopback SSRF, and respect explicit response-size caps. Keep `vpp mcp` and `vpp gui` strictly read-only by default (mutations require `--allow-write` and log hash-chained ledger events), bind loopback by default, and fail closed on non-loopback binds without `--auth-token-env`.
- **Artifact Integrity:** Verify SHA-256 / HMAC signatures on local SQLite caches, packaged ML models, and `RunManifest` v2 files before trusting their contents, and never fall back silently to unverified artifacts.

### 2. Anti-Relaxation Policy (Never Trade Safety for Green Tests)

Preserving security and design invariants always takes strict precedence over making a test pass:

- Never convert a fail-closed check into a fail-open fallback, silent warning, or default-allow rule.
- Never widen allowlists, path roots, or validation patterns with wildcards (`*`, `/*`) to work around a failing check.
- Never weaken test assertions, add unjustified `pytest.skip` calls, mask race conditions with `time.sleep`, or silence SAST/CodeQL warnings with inline suppressions—fix the root cause instead.
- If two requirements appear to conflict under an edge case, flag the trade-off explicitly in the PR/MR description and resolve it with maintainers before merging.

### 3. Four-Pillar Testing Standard

Every new module, parser, pass, CLI flag, or security-sensitive change must ship with dedicated automated unit tests covering all four pillars:

1. **Ergonomics:** Invalid, empty, or misleading user inputs, sensible defaults, clean exit codes, and clear diagnostic error messages.
2. **Operational Edge Cases:** Empty/zero/max-size payloads, read-only directories, partial failures, retries/idempotency, timeouts, concurrent access, and clean rollback on error.
3. **Cross-Component Boundaries:** Schema/contract serialization and deserialization, version mismatches, upstream error propagation, and context/policy preservation across pipeline seams.
4. **Adversarial Fail-Closed Gates:** Malicious payloads (path traversal, symlink loops, XXE, ZIP/nesting bombs, SSRF/HTTPS downgrades, CSV/Markdown/HTML injection, `NaN`/`Inf`/`bool` type confusion, signature tampering) proving security controls explicitly reject and fail closed.

### 4. Cross-Python, Supply-Chain & Zero-Drift Hygiene

- **Python 3.11+ Compatibility:** All Python files under `src/`, `tests/`, `scripts/`, `packaging/`, `fuzz/`, and `benchmarks/` must parse cleanly under Python 3.11 (`ast.parse(..., feature_version=(3, 11))` — avoid Python 3.12+-only f-string syntax).
- **Hash-Locked Supply Chain:** When dependencies change in `pyproject.toml`, update all affected lockfiles under `packaging/requirements-*.txt` and `examples/deploy/requirements-runtime.txt` with `--require-hashes` and zero version splits across Python/OS targets. Never add unhashed `pip install`, `--upgrade pip`, or isolated `python -m build` commands (always use `--no-isolation`).
- **Workflow & Container Pinning:** Pin GitHub Actions to full 40-character commit SHAs, declare least-privilege `permissions:` with `persist-credentials: false`, and pin container `FROM` base images to multi-arch `@sha256:` digests.
- **Automated Drift Gate:** Run `python3 scripts/check_release_drift.py` before opening or updating a PR/MR to verify version, lockfile, `.dockerignore`, workflow, Python 3.11 AST, and documentation parity.
- **Signed Commits & Plain-English Docs:** Sign commits with SSH or GPG keys where configured, and update user-facing docs and `CHANGELOG.md` in clear, plain English in the same PR/MR (reserving dense low-level internals for ADRs, Deep Dives, and inline docstrings).

## Run Core Checks

Run the mechanical zero-drift and Python 3.11 AST gate:

```bash
python3 scripts/check_release_drift.py
```

Run the full test suite:

```bash
pytest tests/ -v
```

Targeted `v2.2` core, security, and ML suites:

```bash
pytest tests/test_cli_v2.py tests/test_storage_duckdb.py tests/test_scoring_v2.py tests/test_bod_26_04.py -v
pytest tests/test_diff_engine.py tests/test_reporting_v2.py tests/test_runmanifest.py tests/test_tui_pilot.py -v
pytest tests/test_xxe_hardening.py tests/test_streaming_parsers.py tests/test_intel_v2.py tests/test_demo_offline.py -v
pytest tests/test_cicd_codeql_and_py311_gates.py tests/test_ml_quarterly_corpus_and_pipeline.py -v
pytest tests/test_iter2_cross_component.py -v
```

### Inference & ACI Reliability Regression Guards

When modifying finding-text inference rules, conflict tokens, `ACI@2.0`/`ACI@3.0` rules, ML models, or source-weight knobs, run all inference benchmark guard suites before opening a PR/MR:

```bash
pytest tests/test_topn_exposure_inference.py tests/test_aci_v2.py tests/test_ml_aci_v3.py tests/test_ml_quarterly_corpus_and_pipeline.py -v
```

These suites assert positive/negative phrase separation, capability confidence bounds, model signature/size/quality gates, and packaged `tn_triage.json` defaults.

## Contribution Scope and Quality Bar

### Documentation changes

- Write general documentation (READMEs, usage guides, troubleshooting, changelogs, and runbooks) in clear, plain English explaining *what* a feature does, *why* it matters, and *how* to use it.
- Keep command examples aligned with the 14 `v2.2` CLI subcommands (`vpp scan`, `vpp demo`, `vpp diff`, `vpp ui`, `vpp gui`, `vpp export`, `vpp verify`, `vpp defer`, `vpp intel`, `vpp ml`, `vpp mcp`, `vpp assets`, `vpp simulate`, `vpp triage`) and `src/vulnparse_pin/cli/args.py`.
- Link related docs when introducing new concepts and ensure all relative links resolve cleanly (`scripts/check_release_drift.py`).
- If behavior changes, update docs and `CHANGELOG.md` in the same PR/MR.

### Parser and normalization changes

- Implement `iter_batches(batch_size=...)` yielding `NormalizedFindingRecord` batches while maintaining single-pass `parse() -> ScanResult` compatibility.
- Use `lxml` via `src/vulnparse_pin/parsers/_xml_security.py` for XML (never `defusedxml` or `xml.etree` on untrusted XML) and streaming parsers for JSON/SARIF/JSONL.
- Preserve parser detection confidence behavior, `--allow-large` (up to 50 GiB) enforcement, and evidence reporting.
- Add 4-pillar regression tests (including fuzz/adversarial inputs) for every new edge-case input.

### DuckDB storage & pass pipeline changes

- Preserve the 17-table DuckDB schema contract (including `triage_runs` in `src/vulnparse_pin/storage/schema.sql`), canonical v2 identity (`aid_v2_` / `fid_v2_`), `0o600` creation/commit umask handling, and deterministic ordering.
- Keep `ACI@2.0` / `ACI@3.0`, `Scoring@3.0`, `Triage@2.0` (`default` and `bod-26-04`), `Remediation@1.0`, `TopN@2.0`, and `Summary@2.0` pass contracts and `derived` output structure intact.
- Add or update pass and storage contract tests.

### Enrichment and feed handling changes

- Maintain strict `--offline` isolation (never make network calls or allow HTTP/HTTPS URLs when `--offline` is set).
- Preserve `0o600` POSIX permissions, symlink rejection, SSRF/redirect guards, and HMAC/SHA-256 verification on local SQLite/feed caches.
- Document new config keys or environment variables in `Configs.md`, `Installation.md`, and `CHANGELOG.md`.

## Pull Request / Merge Request Checklist

1. `python3 scripts/check_release_drift.py` passes with zero drift or Python 3.11 AST issues.
2. Targeted and full `pytest` suites pass locally with zero unjustified skips, covering all 4 test pillars (ergonomics, operational edges, cross-component boundaries, and adversarial fail-closed gates).
3. New or modified Python files carry `# SPDX-License-Identifier: Apache-2.0` and introduce zero copyleft runtime dependencies.
4. Security invariants are preserved with zero fail-open fallbacks, allowlist wildcards, or SAST/CodeQL suppressions.
5. Any user-visible behavior, CLI flag, dependency lockfile, or schema change is documented in plain English and reflected in `CHANGELOG.md` (plus JSON Schema updates under `src/vulnparse_pin/core/schemas/` where applicable).
6. Security-sensitive changes include rationale and threat-model notes in the PR/MR description, and architecture-impacting changes reference an ADR.

## Commit and Review Guidance

- Keep PRs/MRs focused and reviewable; prefer incremental changes over broad rewrites.
- Sign commits (`git commit -S`) when contributing to protected release branches.
- Include before/after behavior and exact verification commands run in the PR/MR description.

## Reporting Bugs and Proposing Features

Please include:

1. VulnParse-Pin version (`vpp --version`).
2. Exact command used (redact sensitive paths/tokens).
3. Input format and approximate finding count.
4. Relevant logs (`--log-level INFO` or `DEBUG`) and error text.
5. Expected vs actual behavior.

## Related Docs

- [Testing Guide](documentation/docs/Testing%20Guide.md)
- [Security Features](documentation/docs/Security%20Features.md)
- [Extension Playbooks](documentation/docs/Extension%20Playbooks.md)
- [ADR Workflow](documentation/docs/ADR%20Workflow.md)
- [Architecture Review Checklist](documentation/docs/Architecture%20Review%20Checklist.md)
- [Deprecation and Versioning Policy](documentation/docs/Deprecation%20and%20Versioning%20Policy.md)
- [Usage](documentation/docs/Usage.md)
- [Upgrade and Migration](documentation/docs/Upgrade%20and%20Migration.md)
- [Troubleshooting](documentation/docs/Troubleshooting.md)
- [Workflow Examples](documentation/docs/Workflow%20Examples.md)
- [Deployment Options](documentation/docs/Deployment%20Options.md)
