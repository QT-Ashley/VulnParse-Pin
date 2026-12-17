# Runtime Policy Deep Dive

This page explains runtime control-plane policy in VulnParse-Pin **v2.2.0** (`Apache-2.0`): `PermFileHandler` (PFH), `_UMASK_LOCK` & non-PFH atomic writes, DuckDB workspace permissions and resource pragmas, read-only `vpp verify` enforcement, signed ML artifact verification (`VP_MODEL_HMAC_KEY`), webhook/handoff HMAC signing (`VP_WEBHOOK_HMAC_KEY`, `VP_HANDOFF_HMAC_KEY`), `vpp mcp`/`vpp gui` HTTP, `--mcp-scopes`, `--allowed-host`, OCC `409 Conflict`, and `--allow-write` controls, `assets.d/`/`decisions.d/` GitOps overlays, logging policy, and `RunContext` / `Services` wiring.

## Scope

Primary implementation files:

- `src/vulnparse_pin/app/bootstrap.py`
- `src/vulnparse_pin/cli/commands.py` (façade over `src/vulnparse_pin/cli/subcommands/export_verify_cmd.py`: `_build_verify_pfh`, `run_verify_command`; `intel_cmd.py`: `run_intel_command`; `surfaces_cmd.py`: `run_gui_command`, `run_mcp_command`; `triage_cmd.py`: `run_triage_command`)
- `src/vulnparse_pin/app/output.py` (`rollback_safe_export_target`, `_MultiExportRollbackSession`)
- `src/vulnparse_pin/core/assets_context.py` (`assert_decision_target_not_protected`)
- `src/vulnparse_pin/core/classes/dataclass.py` (`RunContext`, `Services`, `WebhookRuntimeConfig`)
- `src/vulnparse_pin/core/deferral_tx.py` (`execute_transactional_deferral`, `DeferralOccConflictError`)
- `src/vulnparse_pin/core/diff_engine.py` (`_evaluate_db_vex_fallback`, `vex_not_affected` DB-backed re-evaluation) and `src/vulnparse_pin/core/vex.py` (`load_vex_registry_from_db`)
- `src/vulnparse_pin/core/handoff.py` (`atomic_write_bytes_pinned`)
- `src/vulnparse_pin/io/pfhandler.py` (`PermFileHandler`, `_UMASK_LOCK`, `_is_trusted_darwin_root_symlink`, `O_NONBLOCK` / `O_EXCL` / `O_NOFOLLOW` + `st_nlink <= 1` guards)
- `src/vulnparse_pin/storage/db.py` (`VppDatabase`, `_resolve_duckdb_pragmas`, `checkpoint`, `copy_readonly_duckdb_snapshot`, `_check_no_symlinks_or_loops`, `_validate_duckdb_paths`, `open_dir_pinned_nofollow`, `mkdir_parents_pinned`, `ensure_safe_dir_non_pfh`, `open_for_write_non_pfh`)
- `src/vulnparse_pin/ml/registry.py` (`load_signed_model`, `MODEL_HMAC_ENV`)
- `src/vulnparse_pin/triage/` (`playbook_loader.py`, `router.py`, `script_compiler.py`, `analyzer.py`, `packager.py`: `TRIAGE_HMAC_ENV = "VP_TRIAGE_HMAC_KEY"`, `re._parser` AST ReDoS validation, `64`-level JSON nesting limit, archive collision/trailing-slash rejection, workspace allowlisting, archive bomb limits, and `TriageEvidenceManifest@1.0` HMAC verification)
- `src/vulnparse_pin/mcp/prompts.py` (`list_mcp_prompts`, `get_mcp_prompt`, `_validate_prompt_arg_value`, `_validate_run_id`)
- `src/vulnparse_pin/mcp/server.py` (`validate_http_security`, `HttpSecurityPolicy`, `VppMcpServer`)
- `src/vulnparse_pin/mcp/tools.py` (façade over `src/vulnparse_pin/mcp/handlers/common.py`: `parse_mcp_scopes`; `tool_output_schemas.py`: `MCP_TOOL_OUTPUT_SCHEMAS`; and `src/vulnparse_pin/mcp/handlers/dispatcher.py`: `McpToolDispatcher`, `_prevalidate_db_run`, `_prevalidate_writable_target_no_mkdir`)
- `src/vulnparse_pin/utils/prompt_sanitization.py` (`sanitize_untrusted_text`, `frame_untrusted_payload`)
- `src/vulnparse_pin/ui/gui_server.py` (`VppGuiHttpServer`, `_VppGuiHttpHandler`, `create_gui_http_server`, `OccConflictError`)
- `src/vulnparse_pin/utils/logger.py`
- `src/vulnparse_pin/cli/args.py`

## Runtime bootstrap sequence (`initialize_runtime`)

1. Resolve `AppPaths.resolve(portable=...)` (XDG/platform app-data vs `--portable` `./data/`).
2. Create required directories (`paths.ensure_dirs()`).
3. Initialize bootstrap `LoggerWrapper` (`bootstrap.log`).
4. Construct `PermFileHandler` via `build_pfh(paths, logger, args)`.
5. Load, validate, and project configs via `ConfigSource -> ConfigValidator -> ConfigProjector`.
6. Initialize `FeedCacheManager`, optional `NVDFeedCache`, `LedgerService`, and `WebhookRuntimeConfig`.
7. Assemble frozen `Services` and `RunContext`.
8. Rebind `LoggerWrapper` to the run-specific log file (`build_run_log()`).
9. Construct `SchemaDetector(PARSER_SPECS)`.

## `RunContext` and `Services`

`Services` (`feed_cache`, `nvd_cache`, `scoring_config`, `topn_config`, `post_enrichment_index`, `ledger`, `runmanifest_mode`, `nmap_ctx_config`, `webhook_config`, `global_config`, `enrichment_stats`, `db`, `run_id`, `asset_matcher`, `decisions_registry`) and `RunContext` (`paths`, `pfh`, `logger`, `services`, plus promoted optional fields `enrichment_stats`, `db`, `run_id`, `asset_matcher`, `decisions_registry` copied from `services` in `__post_init__` when omitted) are frozen dataclasses so runtime policy cannot be mutated mid-run.

## PFH Policy (`PermFileHandler`) and CLI Defaults

`build_pfh()` constructs `PermFileHandler` with secure-by-default flags from `cli/args.py`:

| Flag / Attribute | Default | Override Flag | Effect |
| --- | --- | --- | --- |
| `forbid_symlinks_read` | `True` | `--allow-symlinks-read` | Rejects symlinks and symlink ancestors on read |
| `forbid_symlinks_write` | `True` | (fail-closed) | Rejects symlinks and symlink ancestors on write |
| `enforce_roots_on_read` | `False` | `--enforce-root-read` (`-err`) | Confines reads to `allowed_roots` (`paths.base_dir`, `config_dir`, `cache_dir`, `log_dir`, `output_dir`) |
| `enforce_roots_on_write` | `True` | (enforced) | Confines writes to authorized output paths & `allowed_roots` |
| `file_mode` (POSIX) | `0o600` | `--file-mode` (`-fm`) | Owner-only read/write permissions on created files |
| `dir_mode` (POSIX) | `0o700` | `--dir-mode` (`-dm`) | Owner-only permissions on created directories |

> [!IMPORTANT]
> **`--enforce-root-read` with vs. without `--portable`:** `build_pfh()` anchors `root_dir` to `paths.base_dir`. When `--portable` (`-P`) is **not** set, `paths.base_dir` is the OS user data directory (e.g., `~/.local/share/VulnParse-Pin/`), so `--enforce-root-read` fails closed (`FilePathError`) on scan or manifest files under `$PWD`. When `--portable` **is** set, `paths.base_dir` is `$PWD`, allowing reads under `$PWD` while still blocking reads outside `$PWD` and `./data/`.

Diagnostic mode:

```bash
vpp scan --debug-path-policy
```

prints `pfh.describe_policy()` and exits without running a scan.

## `_UMASK_LOCK`, Non-PFH Atomic Writes, and DuckDB Path Hardening

Because `os.umask()` is process-global, `src/vulnparse_pin/io/pfhandler.py` defines `_UMASK_LOCK = threading.Lock()`. Both PFH and `src/vulnparse_pin/storage/db.py` serialize `umask` transitions under `_UMASK_LOCK`:

- **`PermFileHandler` `O_NONBLOCK`, `O_EXCL`, `dir_fd` & `st_nlink <= 1` guards (`pfhandler.py`):** `open_for_read()` and `open_for_write()` open files with `O_NONBLOCK` (and `O_CREAT | O_EXCL` when `overwrite=False`) using parent `dir_fd` pinned via `open_dir_pinned_nofollow()`, re-verify `(st_dev, st_ino)` parent identity after opening, enforce `stat.S_ISREG(st.st_mode)` and `st.st_nlink <= 1` (rejecting FIFOs, device nodes, and hardlinked targets), and clear `O_NONBLOCK` via `fcntl` before returning write descriptors.
- **Parent-pinned `dir_fd` creation & atomic writes (`open_dir_pinned_nofollow`, `mkdir_parents_pinned`, `atomic_write_bytes_pinned`):** `open_dir_pinned_nofollow()` traverses from `/` segment-by-segment with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` (honoring `_is_trusted_darwin_root_symlink()` at depth 0 only); `mkdir_parents_pinned()` creates missing segments one by one while recording created paths for rollback; `atomic_write_bytes_pinned()` (`core/handoff.py`) stages temp files inside the pinned parent `dir_fd`, checks `st_nlink <= 1`, and cleans up on `BaseException`.
- **`ensure_safe_dir_non_pfh(dir_path, dir_mode=0o700)` and `open_for_write_non_pfh(target_path, file_mode=0o600, dir_mode=0o700)`:** Check every path ancestor against symlinks and `ELOOP` loops (`_check_no_symlinks_or_loops`), create missing directories with `0o777 & ~dir_mode` under `_UMASK_LOCK`, verify existing targets against symlinks/non-regular files/hardlinks, and atomically replace targets via `os.replace()`.
- **Non-aborting multi-resource rollbacks (`deferral_tx.py`, `app/output.py`):** `execute_transactional_deferral()` aggregates any `restore_db_run_snapshot()` and `rollback_yaml_file_safely()` failures into a combined `RuntimeError` rather than masking the second cleanup step; `rollback_safe_export_target()` and `_MultiExportRollbackSession` snapshot pre-existing targets once before writes and run all LIFO file + directory rollbacks without aborting early.
- **`VppDatabase`, DuckDB Pragmas & Post-Commit `checkpoint()`:** Before opening `.vpp.db`, validates the DB path, all ancestors, and `.wal` / `.tmp` sidecars against symlinks and `ELOOP`. In read-write mode on POSIX, `duckdb.connect()` and `BEGIN TRANSACTION` execute with `umask(0o177)` under `_UMASK_LOCK` so `.vpp.db` and `.wal` are born `0o600` without a race window, followed by `_chmod_0600_if_exists()`. `_resolve_duckdb_pragmas()` strictly validates `VPP_DUCKDB_MEMORY_LIMIT`, `VPP_DUCKDB_THREADS` (`1..256`), and `temp_directory` (rejecting quotes/semicolons/control chars and symlinks, creating `0o700`), and `VppDatabase.checkpoint()` compacts `.wal` back to `0 B` post-commit while re-verifying `0o600` perms.
- **GitOps Overlays (`assets.d/` & `decisions.d/`), Protected Targets & DB-Backed VEX Re-Evaluation:** `--assets` and `--decisions` accept either a single YAML file or a directory (`assets.d/` / `decisions.d/`) loaded in deterministic lexicographic order with symlink/non-regular file rejection, `32 MiB`/file & `64 MiB`/dir caps, and fail-closed duplicate-ID conflict detection. `assert_decision_target_not_protected()` (`assets_context.py`) blocks decision/fragment/export writers from overwriting `assets.yaml`, `assets.d/`, `config.yaml`, `scoring.json`, `tn_triage.json`, `.git`, or DuckDB files. During `vpp diff`, `load_vex_registry_from_db()` and `_evaluate_db_vex_fallback()` (`diff_engine.py`) re-evaluate persisted VEX claims (enforcing `requires_subcomponent_purl` and `VEX_CONFLICT_OVERRIDE`), reopening stale `vex_not_affected` rows to `open` when no valid suppression still applies.
- **Darwin SSV root symlink exception (`_is_trusted_darwin_root_symlink()`):** Both `PermFileHandler` (`_inspect_raw_symlinks` and `allow_workspace_root` in `src/vulnparse_pin/io/pfhandler.py`) and `_check_no_symlinks_or_loops()` (`src/vulnparse_pin/storage/db.py`) invoke `_is_trusted_darwin_root_symlink(cur, st)` when traversing path segments. It returns the canonical target `Path` strictly when `sys.platform == "darwin"`, `stat.S_ISLNK(st.st_mode)` is true, `cur.as_posix()` is one of macOS's three immutable Signed System Volume entries in `_DARWIN_ROOT_SYMLINK_TARGETS` (`/var -> private/var` or `/private/var`, `/tmp -> private/tmp` or `/private/tmp`, `/etc -> private/etc` or `/private/etc`), the symlink itself is owned by `uid 0` (`st.st_uid == 0`), `os.readlink(cur)` matches the exact expected target, and `os.lstat(target_path)` verifies a root-owned (`st_uid == 0`) non-symlink directory under `/private`. Traversal then re-anchors `cur` to `target_path` so every subsequent child segment remains subject to strict `os.lstat` symlink and `ELOOP` rejection.

## Read-Only Default Policy on `vpp verify` (`_build_verify_pfh`)

`run_verify_command()` (`src/vulnparse_pin/cli/subcommands/export_verify_cmd.py`, re-exported via `src/vulnparse_pin/cli/commands.py`) uses `_build_verify_pfh(args)` rather than `initialize_runtime(args)`:

- Attaches a silent `logging.NullHandler()` logger and calls `build_pfh(paths, silent_logger, args)` **without** calling `paths.ensure_dirs()`, so `vpp verify` performs **zero writes** to `$HOME`, `$XDG_DATA_HOME`, `$XDG_CONFIG_HOME`, or `$XDG_CACHE_HOME` (allowing execution in read-only containers and `0o500` home environments).
- Directories and log files are created only if the operator explicitly passes a non-default `--log-file` (`!= "vulnparse_pin.log"`).
- All security flags (`forbid_symlinks_read=True`, `--allow-symlinks-read`, `--enforce-root-read`, `--portable`) remain strictly enforced across both the RunManifest file and every non-null artifact listed in `manifest["outputs"]`.

## Signed ML Artifact Verification (`VP_MODEL_HMAC_KEY`)

`load_signed_model()` (`src/vulnparse_pin/ml/registry.py`) loads distilled JSON and optional ONNX ML artifacts fail-closed:

- **Filesystem & size caps:** `_read_verified_regular_bytes()` inspects path ancestors via `_check_no_symlinks_or_loops()`, opens with `O_NOFOLLOW | O_NONBLOCK`, rejects symlinks, non-regular files, and world-writable (`S_IWOTH`) files on POSIX, and enforces strict byte limits (`MAX_MODEL_ARTIFACT_BYTES = 2 * 1024 * 1024` strictly `< 2 MiB` for JSON models, `MAX_SIGNATURE_ARTIFACT_BYTES = 64 * 1024`, and `MAX_ONNX_ARTIFACT_BYTES = 64 * 1024 * 1024`). Non-standard JSON constants (`NaN`, `Infinity`) are rejected.
- **Anti-downgrade signature checks:** Every artifact requires a companion `.sig.json`. When `VP_MODEL_HMAC_KEY` (`MODEL_HMAC_ENV`) is set, `_verify_signature_payload()` **requires** `mode == "hmac-sha256"` and rejects plain `sha256` signatures (preventing downgrade). Conversely, `hmac-sha256` artifacts fail closed when `VP_MODEL_HMAC_KEY` is unset. Companion `onnx_path` entries inside metadata must be relative without `..` traversal.

## Webhook HMAC Signing (`VP_WEBHOOK_HMAC_KEY`)

`WebhookRuntimeConfig` (`src/vulnparse_pin/core/classes/dataclass.py`) defaults `signing_key_env` to `"VP_WEBHOOK_HMAC_KEY"` (`key_id: "primary"`, `replay_window_seconds: 300`, `max_payload_bytes: 262144`). `ConfigValidator` enforces HTTPS-only webhook URLs without embedded credentials and private/loopback/metadata IP blocking unless explicitly overridden (`VP_WEBHOOK_ALLOW_PRIVATE`).

## `vpp mcp` and `vpp gui` HTTP, `--mcp-scopes`, `--allowed-host` & `--allow-write` Enforcement

Both `vpp mcp --transport streamable-http` (`src/vulnparse_pin/mcp/server.py`) and `vpp gui` (`src/vulnparse_pin/ui/gui_server.py`) share fail-closed HTTP, sanitization, and write-gating controls:

- **Read-only by default, `--mcp-scopes`, guided prompts, `outputSchema` & cold-workspace introspection:** Of the `13` MCP tools, the `8` read-only tools (including `vpp_list_triage_runs`) are enabled by default and the `5` write tools (`vpp_scan_and_diff`, `vpp_propose_deferral`, `vpp_export_dossier`, `vpp_create_handoff`, `vpp_create_triage_plan`)—along with GUI write modals (deferral recording, Shadow-IT promotion, and Handoff Builder)—are blocked (`ToolDisabledError` / HTTP `403`) unless `--allow-write` is explicitly passed. `vpp mcp --mcp-scopes` accepts a comma-separated subset of `read,export,handoff,defer,scan,triage`; requesting any write scope without `--allow-write` fails closed at startup. All `13` tools expose Draft 2020-12 `outputSchema` contracts (`MCP_TOOL_OUTPUT_SCHEMAS`) and TDQS metadata (`tool_specs.py`), and `prompts.py` serves `4` guided workflow prompts (`prompts/list`, `prompts/get`) validated fail-closed via `_validate_prompt_arg_value()` (`MAX_PROMPT_ARG_LEN = 256`, rejecting control/BiDi/NUL characters) and `_validate_run_id()`. In `surfaces_cmd.py`, read-only `vpp mcp` automatically allows cold-workspace introspection before `.vpp.db` exists (validating symlinks, parent readability, and `--workspace-root` confinement without creating orphan files or needing any special flag), while write handlers enforce `_prevalidate_db_run()` and `_prevalidate_writable_target_no_mkdir()` before opening RW handles or creating parent directories, and `vpp_create_triage_plan` enforces pre-write kit validation and a `16 MiB` rollback snapshot cap (`_MAX_ROLLBACK_SNAPSHOT_BYTES`).
- **Triage AST ReDoS, JSON depth & archive collision policy (`src/vulnparse_pin/triage/`):** `playbook_loader.py` validates custom playbook regexes via stdlib `re._parser` AST walking (`_validate_regex_ast` under flags `0` and `re.IGNORECASE`), `analyzer.py` enforces a `64`-level JSON nesting limit, and `packager.py` rejects trailing slashes on regular archive members plus duplicate, NFC/casefold, and file-vs-directory collisions (`_record_archive_member_collision_free`).
- **Triage bundle anti-downgrade (`VP_TRIAGE_HMAC_KEY` & `--require-hmac`):** `vpp triage pack` signs `TriageEvidenceManifest@1.0` with HMAC-SHA256 when `VP_TRIAGE_HMAC_KEY` (or `--triage-hmac-env`) is set; `vpp triage verify`, `vpp verify`, and `vpp defer --triage-manifest` verify HMAC signatures whenever the key env var is set or `--require-hmac` is passed (failing closed if absent or unverified).
- **Loopback, non-loopback `--auth-token-env` & `--allowed-host`:** `validate_http_security()` rejects any non-loopback bind host unless `--auth-token-env <ENV_VAR>` is set and points to a secret of at least `16` characters; when configured, every request requires `Authorization: Bearer <token>` (`hmac.compare_digest`). Explicit `--allowed-host` is required for wildcard binds (`0.0.0.0` / `::`) while wildcard `Host` headers are rejected fail-closed.
- **Header, framing, concurrency & prompt sanitization:** `HttpSecurityPolicy` rejects duplicate `Host`, `Origin`, `Sec-Fetch-Site`, `Authorization`, `Content-Length`, and `X-VPP-CSRF` headers, rejects `Transfer-Encoding` (`501`), performs deferred `Expect: 100-continue` validation, enforces exact `Host` allowlisting (blocking DNS rebinding), validates `Origin` host/port when present (`403`), bounds concurrency (`MAX_HTTP_CONCURRENCY = 32`), caps body size (`MAX_MESSAGE_BYTES = 4 MiB`), and caps JSON nesting depth (`MAX_JSON_DEPTH = 64`). `prompt_sanitization.py` strips ANSI/BiDi/control characters and frames untrusted scanner/VEX fields in MCP responses.
- **GUI `Sec-Fetch-Site`, CSRF, OCC `409 Conflict` & zero-CDN CSP:** `VppGuiHttpServer` validates `Sec-Fetch-Site` / `Origin` / `Referer`, enforces a per-server random 256-bit `X-VPP-CSRF` token on `POST /api/rpc` (`403` on mismatch), and enforces optimistic concurrency control (`ETag` / `If-Match` / `expected_*_sha256` -> HTTP `409 Conflict` on stale mutations). `GET /` serves the self-contained HTML workbench with `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and a zero-CDN `Content-Security-Policy` (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'`).

## Logging Policy (`LoggerWrapper`)

`LoggerWrapper` (`src/vulnparse_pin/utils/logger.py`) configures a `DEBUG` file handler (ANSI-stripped) and a CLI-level console handler (`INFO` default, custom `SUCCESS` level `25`).

## Related pages

- [Security Features](Security%20Features.md)
- [Threat Model](Threat%20Model.md)
- [Caching Deep Dive](Caching%20Deep%20Dive.md)
- [Usage](Usage.md)
