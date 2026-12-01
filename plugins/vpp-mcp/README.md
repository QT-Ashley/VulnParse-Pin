# VulnParse-Pin MCP Plugin (`vpp-mcp`)

Local-first MCP server and SEP-1865 interactive workbench (`ui://vpp/workbench.html`) for VulnParse-Pin v2.1.0.

## Security Model

- **Read-only by default**: Opens `.vpp.db` with `read_only=True` and exposes 7 inspection, explanation, simulation, diff, and RunManifest verification tools.
- **Write tools are opt-in**: Pass `--allow-write` to expose `vpp_scan_and_diff`, `vpp_propose_deferral` (requires non-empty falsifiable `assumptions`, `owner`, and future `expires_at`, and appends `MCP_DEFERRAL_PROPOSED` to the hash-chained `ledger_events`), and `vpp_export_dossier` (strictly confined by `PermFileHandler` to the workspace root).
- **Zero stdout pollution on `stdio`**: All banners, logs, and handler prints are redirected to `stderr`.
- **Fail-closed `streamable-http`**: Binds `127.0.0.1:8765` by default; non-loopback `--host` refuses startup unless `--auth-token-env` is set to a non-empty secret (>= 16 chars). Enforces strict `Host`, `Origin`, Bearer `Authorization` (`hmac.compare_digest`), and `4 MiB` max request size.

## Quick Start

```bash
# Default read-only stdio transport
vpp mcp --db .vpp.db

# Streamable HTTP on loopback
vpp mcp --db .vpp.db --transport streamable-http --host 127.0.0.1 --port 8765

# Enable opt-in write tools (local workspace only)
vpp mcp --db .vpp.db --allow-write --decisions decisions.yaml
```
