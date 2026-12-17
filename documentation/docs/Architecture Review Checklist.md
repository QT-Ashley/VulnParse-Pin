# Architecture Review Checklist

Use this checklist for PRs that change streaming parsers (including `ocsf_parser.py`), DuckDB schema/repositories (17 tables including `triage_runs`), pass orchestration (`ACI@2.0`/`ACI@3.0`, `Scoring@3.0`, `Triage@2.0` + VEX & BOD 26-04 waiver gates, `Remediation@1.0`, `TopN@2.0`, `Summary@2.0`), BOD 26-04 forensic triage (`src/vulnparse_pin/triage/`), `DiffEngine` + `RemediationHandoff@1.0`, enrichment caches (6 SQLite indexes including `vulncheck_euvd.py`), offline ML (`src/vulnparse_pin/ml/` including `triage_archetype.py`), MCP server (`src/vulnparse_pin/mcp/`), local browser GUI (`src/vulnparse_pin/ui/gui_server.py`), inventory compilation (`src/vulnparse_pin/core/inventory_compiler.py`), `assets.d/`/`decisions.d/` overlays, reporting templates, runtime security defaults, or dependencies.

## Trigger Criteria

Run this checklist when any of the following is true:

1. Parser detection, streaming readers (including `.gz` `BoundedDecompressStream`), or XML/SARIF/OCSF/CSV security guards change
2. DuckDB `.vpp.db` schema (`schema.sql`), `ensure_v21_schema()`, resource pragmas (`VPP_DUCKDB_MEMORY_LIMIT`, `VPP_DUCKDB_THREADS`, `temp_directory`), `checkpoint()`, or repository queries (`repositories.py`) change
3. Pass order, dependency declarations, `Scoring@3.0` / `Triage@2.0` / VEX (`core/vex.py`) / `Remediation@1.0` / `RemediationHandoff@1.0` (`core/handoff.py`) / `DiffEngine` semantics change
4. Enrichment cache signing, HTTPS streaming / pinned-IP SSRF, or CVSS provenance precedence changes
5. Offline ML registry/models (`src/vulnparse_pin/ml/`), MCP tools/HTTP server (`src/vulnparse_pin/mcp/`), GUI server (`src/vulnparse_pin/ui/gui_server.py`), `prompt_sanitization.py`, or inventory compiler (`src/vulnparse_pin/core/inventory_compiler.py`) change
6. Security-sensitive defaults (PFH, `_UMASK_LOCK`, read-only `vpp verify`/`vpp intel status`/`vpp mcp`/`vpp gui`, CSV sanitization, Jinja2/HTML escaping) change
7. Runtime or optional dependencies are added or upgraded in `pyproject.toml`

## Checklist

### 1. Clean-Room Licensing & Dependency Gate (`Apache-2.0`)

- [ ] Zero `AGPL`, `GPL`, or `LGPL` runtime dependencies introduced (e.g., no LGPL `cvss` library; keep stdlib clean-room `cvss_utils.py`).
- [ ] New files include `# SPDX-License-Identifier: Apache-2.0` (or `-- SPDX-License-Identifier: Apache-2.0` for SQL).
- [ ] Hardened `lxml` (`_xml_security.py`) is used for XML; `defusedxml` is never reintroduced.

### 2. Streaming, DuckDB & Contract Integrity

- [ ] Parsers stream in bounded memory (`iter_batches`) without whole-file `json.load()` or unpruned DOM trees (and gzip inputs use `BoundedDecompressStream` ratio/byte/depth caps).
- [ ] All DuckDB SQL queries use `?` parameters and deterministic `ORDER BY` tie-breakers, and DuckDB `memory_limit`/`threads`/`temp_directory` pragmas are strictly validated.
- [ ] `.vpp.db`, `.wal`, and `.tmp` paths are validated via `_validate_duckdb_paths()`, created `0o600` under `_UMASK_LOCK`, and compacted post-commit via `VppDatabase.checkpoint()`.
- [ ] `Triage@2.0`, fail-closed VEX evaluation (`VEX_CONFLICT_OVERRIDE`), BOD 26-04 `TriagePlaybook@1.0` / `TriageEvidenceManifest@1.0` & DB-backed 3-day `forensic_evidence` waiver gates, `RemediationHandoff@1.0`, `DiffEngine`, and `RunManifest` (`vex_sha256`, `ledger_events`) contracts remain deterministic and schema-valid.

### 3. Security & Fail-Closed Defaults

- [ ] `VP_FEED_CACHE_HMAC_KEY` and `VP_SQLITE_HMAC_KEY` (across all 6 SQLite caches) reject SHA-256 downgrades and never auto-resign unsigned/tampered caches.
- [ ] `VP_MODEL_HMAC_KEY` (`src/vulnparse_pin/ml/registry.py`) enforces `hmac-sha256` without downgrade, rejects symlinks / `S_IWOTH` files via `O_NOFOLLOW`, and enforces artifact byte caps (`< 2 MiB` distilled JSON, `< 64 KiB` `.sig.json`, `< 64 MiB` ONNX).
- [ ] `VP_WEBHOOK_HMAC_KEY` (`WebhookRuntimeConfig`) and `VP_HANDOFF_HMAC_KEY` sign payloads and enforce pinned-IP HTTPS SSRF protection blocking private/loopback/metadata targets by default.
- [ ] `VP_TRIAGE_HMAC_KEY` (`--require-hmac`) enforces HMAC-SHA256 verification without downgrade, `script_compiler.py` compiles zero-interpolation collectors with strict workspace allowlisting, and `packager.py` enforces archive caps (`512 MiB` archive, `1 GiB` extracted, `4,096` ingested artifacts / `4,160` sealed bundle files, `25:1` ratio, `32 MiB` manifest).
- [ ] `vpp mcp` (`streamable-http`) and `vpp gui` enforce loopback default, reject non-loopback binds without `--auth-token-env` (`>= 16` chars) and explicit `--allowed-host` on wildcard binds, validate single `Host` + `Origin` + `Sec-Fetch-Site` headers, block write mutations unless `--allow-write` (and matching `--mcp-scopes` across `read,export,handoff,defer,scan,triage`) is set, frame untrusted text via `prompt_sanitization.py`, and (for `vpp gui`) require `X-VPP-CSRF` and OCC `ETag`/`If-Match` (`409 Conflict`) alongside zero-CDN `Content-Security-Policy` headers.
- [ ] Remote HTTPS downloads use `allow_redirects=False` with per-hop HTTPS validation (or pinned-IP SSRF validation) and byte caps.
- [ ] `vpp verify` (`_build_verify_pfh`) and `vpp intel status` remain strictly read-only by default (zero `$HOME`/`XDG_*` writes).
- [ ] HTML/Markdown templates enforce `autoescape` / `md_escape`, and CSV exports sanitize formulas by default unless `--no-csv-sanitize --confirm-unsafe-csv` are both given.

### 4. Test Coverage & Verification

- [ ] Streaming parser, XXE/zip-traversal, DuckDB repository, pass contract, and cross-component CLI tests are added/updated.
- [ ] `RunManifest` digest and `vpp verify` tests pass when pass outputs or reporting bundles change.
- [ ] Documentation (`Usage.md`, `Configs.md`, `Architecture.md`, ADRs, `CHANGELOG.md`) reflects user-visible or architectural changes.

## Completion Record (copy into PR)

```markdown
Architecture Review Checklist
- Trigger: <why checklist applies>
- ADR: <link or N/A>
- Apache-2.0 / Clean-Room Deps Verified: <yes/no>
- Compatibility Impact: <none|additive|breaking>
- Tests Updated: <list>
- Docs Updated: <list>
- Rollback Plan: <summary>
```

## Related Docs

- [ADR Workflow](ADR%20Workflow.md)
- [Deprecation and Versioning Policy](Deprecation%20and%20Versioning%20Policy.md)
- [Security Features](Security%20Features.md)
- [Contributing](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/CONTRIBUTING.md)
