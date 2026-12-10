## Summary

<!-- Explain what this change does, why it matters, and link any related issues or ADRs. -->

## Type of Change

- [ ] Bug fix (non-breaking)
- [ ] Security hardening / invariant enforcement
- [ ] Feature / additive capability
- [ ] Packaging / CI / supply-chain update
- [ ] Documentation / examples update

## SSDLC & Code Quality Checklist

Please confirm every applicable item from [CONTRIBUTING.md](../../CONTRIBUTING.md) before requesting review:

### Security & Invariant Integrity
- [ ] **Fail-closed defaults preserved:** Untrusted paths use `PermFileHandler` (symlink/FIFO rejection), runtime DBs/caches stay `0o600`, packaged static assets stay `0o644`, and `--offline` makes zero network calls.
- [ ] **No invariant relaxation:** No fail-open fallbacks, widened allowlists, weakened test assertions, unjustified `pytest.skip`, or inline SAST/CodeQL suppressions.
- [ ] **Threat-model notes included** (required for parser, storage, HTTP/MCP/GUI, enrichment, ML, or packaging changes).

### 4-Pillar Testing & Verification
- [ ] **Ergonomics:** Invalid/misleading inputs and error messages tested.
- [ ] **Operational edge cases:** Empty/max payloads, read-only dirs, concurrency, or rollback behavior tested.
- [ ] **Cross-component boundaries:** Schema/contract serialization and caller/callee integration tested.
- [ ] **Adversarial fail-closed gates:** Malicious inputs (traversal, XXE, bombs, SSRF, injection, `NaN`/`Inf`/`bool`, tampering) explicitly rejected.

### Supply-Chain, Compatibility & Documentation Parity
- [ ] **Apache-2.0 & SPDX:** New/modified Python files include `# SPDX-License-Identifier: Apache-2.0` and add zero copyleft runtime dependencies.
- [ ] **Python 3.11+ & Zero-Drift Gate:** `python3 scripts/check_release_drift.py` passes cleanly.
- [ ] **Lockfiles & Workflows (if touched):** Hash-locked (`--require-hashes`), `--no-isolation`, SHA-pinned actions, and multi-arch `@sha256:` images preserved.
- [ ] **Plain-English Docs & Changelog:** User-visible changes are documented in plain English and reflected in `CHANGELOG.md` (and `src/vulnparse_pin/core/schemas/` if output/config schemas changed).

## Verification Commands Run

```bash
# Paste exact commands and pass/fail summaries run locally
python3 scripts/check_release_drift.py
pytest tests/ -q
```
