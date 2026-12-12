# Caching Deep Dive

This page describes how VulnParse-Pin **v2.2.0** caches threat-intelligence feeds across 6 signed `0o600` SQLite indexes, enforces fail-closed HMAC integrity and anti-downgrade rules, bounds remote HTTPS downloads and offline `.zip` archives, and supports read-only health inspection via `vpp intel status`.

## Scope

Primary implementation files:

- `src/vulnparse_pin/utils/feed_cache.py` (`FeedCacheManager`, `_open_https_stream`, `stream_https_get_bytes`)
- `src/vulnparse_pin/utils/nvdcacher.py` (`NVDFeedCache`)
- `src/vulnparse_pin/utils/enricher.py` (`_SignedSQLiteFeedCache`, `EPSSFeedCache`, `KEVFeedCache`)
- `src/vulnparse_pin/utils/ghsa_enrichment.py` (`GHSAEnrichmentSource`)
- `src/vulnparse_pin/utils/osv_enrichment.py` (`OSVEnrichmentSource`)
- `src/vulnparse_pin/utils/vulncheck_euvd.py` (`VulnCheckEuvdCache`, `refresh_vulncheck_kev_online`, `refresh_euvd_online`)
- `src/vulnparse_pin/utils/exploit_enrichment_service.py` (Exploit-DB `files_exploit.csv`)
- `src/vulnparse_pin/cli/subcommands/intel_cmd.py` (`run_intel_command`) and `src/vulnparse_pin/cli/subcommands/intel_health.py` (`_verify_sqlite_sig_ro`) — re-exported via `src/vulnparse_pin/cli/commands.py`

## Cache Architecture

VulnParse-Pin maintains two complementary cache tiers inside `paths.cache_dir`:

1. **Raw feed cache files (`FeedCacheManager`):**
   - `kev/kev_cache.json`
   - `epss/epss_cache.csv`
   - `exploit_db/files_exploit.csv`
   - `nvd/feeds/nvdcve-2.0-<year|modified>.json.gz` (and `.meta`)
   Each managed feed file has `.sha256`, `.meta.json`, and `.integrity.json` sidecars.
2. **Signed SQLite warm indexes (`0o600` POSIX mode, `.sig.json` sidecars):**
   - `nvd_cache.sqlite3` (`NVDFeedCache`)
   - `epss_cache.sqlite3` (`EPSSFeedCache`)
   - `kev_cache.sqlite3` (`KEVFeedCache`)
   - `ghsa_cache.sqlite3` (`GHSAEnrichmentSource`)
   - `osv_cache.sqlite3` (`OSVEnrichmentSource`)
   - `vulncheck_euvd_cache.sqlite3` (`VulnCheckEuvdCache`)

## HMAC Environment Variables & Anti-Downgrade Rules

| Env Var | Scope | Behavior When Set |
| --- | --- | --- |
| `VP_FEED_CACHE_HMAC_KEY` | `FeedCacheManager` `.integrity.json` sidecars | Requires `mode == "hmac-sha256"` (`HMAC-SHA256(secret, digest)`). |
| `VP_SQLITE_HMAC_KEY` | All 6 SQLite `.sig.json` sidecars (`nvd`, `epss`, `kev`, `ghsa`, `osv`, `vulncheck_euvd`) | Requires `mode == "hmac-sha256"` (`HMAC-SHA256(secret, digest)`). |

### Fail-closed anti-downgrade & zero auto-resign guarantees

- **No silent SHA-256 downgrade:** When `VP_FEED_CACHE_HMAC_KEY` or `VP_SQLITE_HMAC_KEY` is set, any pre-existing or attacker-replaced sidecar claiming `mode: "sha256"` is rejected immediately (`_verify_feed_integrity` returns `False`, `_verify_signature` returns `False`).
- **Zero auto-resign on unsigned/tampered SQLite DBs & hard-fail cache guards:** All 6 SQLite caches verify `.sig.json` before trusting an existing database and open verified read-only mounts using `?mode=ro` URI mode, `PRAGMA query_only = ON`, and `PRAGMA quick_check` with post-verification TOCTOU checks. Symlinks, non-regular files (`non-regular`), world-writable permissions (`stat.S_IWOTH`), unreadable files (`0o000`, enforced even under UID 0), and unexpected `-wal`/`-shm`/`-journal` sidecars (including orphan sidecars) always fail closed—even under `--refresh`, `--refresh-cache`, or `--allow-regen`. Missing `.sig.json`, digest mismatches, or HMAC mismatches never auto-resign the existing DB; NVD, EPSS, KEV, GHSA, and OSV caches quarantine both DB and sidecar to unique `.tampered.<UTCSTAMP>.<pid>.<hex>` backups (failing closed if a pre-existing symlink or non-regular target collides) and rebuild an empty index, while `VulnCheckEuvdCache` fails closed without resetting.
- **Feed quarantine on mismatch:** When `allow_regen=False` (the default), `FeedCacheManager.ensure_feed_checksum()` quarantines mismatched data/sidecars to unique `.tampered.<UTCSTAMP>.<pid>.<hex>` backups (failing closed on symlink/non-regular destination collisions) and raises `FeedChecksumError`. Sidecar regeneration happens only when `--allow-regen` (`allow_regen=True`) is explicitly requested and no security hard-fail state is present.

## Read-Only `vpp intel status` vs `vpp intel sync`

- **`vpp intel status [--feed ...] [--json]`:** Strictly read-only inspection (`_inspect_sqlite_health`, `_verify_sqlite_sig_ro`, `_check_feed_health`). Opens SQLite caches with `?mode=ro` URI mode, `PRAGMA query_only = ON`, and `PRAGMA quick_check`, verifies `.sig.json` and `.integrity.json` with `allow_regen=False`, detects symlinks (`health="symlink"`), non-regular files (`health="non-regular"`), world-writable files (`health="world-writable"`), unreadable `0o000` files even under UID 0 (`health="unreadable"`), unexpected `-wal`/`-shm`/`-journal` sidecars (`health="unexpected-sidecar"`), missing signatures (`health="no-signature"`), or tampering (`health="tampered"`), and reports row counts and freshness without modifying any cache file.
- **`vpp intel sync [--feed all|nvd|epss|kev|exploit_db|ghsa|osv|vulncheck|euvd] [--refresh] [--allow-regen]`:** Validates local feed paths upfront before any network egress, isolates single-feed syncs (syncing `kev`, `epss`, `exploit_db`, `ghsa`, `osv`, `vulncheck`, or `euvd` skips NVD cache initialization), fetches/imports feeds (including `--vulncheck-kev` / `--euvd` offline snapshots or opt-in `--vulncheck-online` / `--euvd-online` pinned-IP HTTPS sync), and updates local caches and SQLite indexes while still failing closed on security hard-fail states (`symlink`, `non-regular`, `world-writable`, `unreadable`, `unexpected-sidecar`).

## Remote HTTPS Streaming & Size Caps

All remote feed downloads (`FeedCacheManager`, NVD, KEV, EPSS, Exploit-DB) use `_open_https_stream()` / `stream_https_get_bytes()` (`src/vulnparse_pin/utils/feed_cache.py`):

- **Per-hop redirect validation:** Calls `requests.get(..., allow_redirects=False, stream=True)` and validates every `301`/`302`/`303`/`307`/`308` `Location` target against `https://` with a non-empty host (up to `max_redirects = 5`), failing closed on any HTTP downgrade.
- **Bounded byte limits:**
  - `MAX_NVD_META_BYTES = 1 MiB` (`1024 * 1024`) for NVD `.meta` files
  - `MAX_REMOTE_FEED_BYTES = 200 MiB` (`200 * 1024 * 1024`) for compressed remote feed downloads
  - `MAX_DECOMPRESSED_FEED_BYTES = 2 GiB` (`2 * 1024 * 1024 * 1024`) for `.gz` decompression

## OSV Offline Archive Guards (`osv_enrichment.py`)

When loading OSV `.zip` bundles (`--osv <bundle.zip>`), `OSVEnrichmentSource._validate_zip_member()` enforces strict fail-closed checks (`OSVSecurityError`):

- Rejects NUL bytes, leading `/` or `\`, backslashes, drive/colon prefixes (`:`), and `..` path-traversal segments.
- Rejects POSIX symlink entries (`stat.S_IFLNK` in `external_attr >> 16`).
- Bounds zip size: `DEFAULT_MAX_ZIP_ENTRIES = 250_000`, `DEFAULT_MAX_ZIP_ENTRY_BYTES = 50 MiB`, `DEFAULT_MAX_ZIP_TOTAL_BYTES = 2 GiB`, and `DEFAULT_MAX_ZIP_RATIO = 500` (for entries `> 10 MiB`).

## TTL Policy (`config.yaml`)

`FeedCacheManager.is_fresh()` evaluates `feed_cache.ttl_hours` (and `feed_cache.feeds.<feed>`):

- `ttl == 0`: always stale.
- `ttl < 0`: never expires.
- `ttl > 0`: fresh while age since `.meta.json` `last_updated` (or `created_at`) `<= ttl`.

## Related pages

- [Enrichment Deep Dive](Enrichment%20Deep%20Dive.md)
- [Configs](Configs.md)
- [Security Features](Security%20Features.md)
- [Threat Model](Threat%20Model.md)
