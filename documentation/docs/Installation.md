# Installation

VulnParse-Pin (`vpp`) is a cross-platform vulnerability intelligence CLI (`Linux`, `macOS`, and `Windows`) distributed under the **Apache License, Version 2.0** (`v2.0.0+`) via native Linux packages (APT/DNF), Homebrew, PyPI, GitHub Releases, and multi-arch OCI containers.

See the [Usage Guide](Usage.md) for all subcommands and flags, [Workflow Examples](Workflow%20Examples.md) for runnable end-to-end workflows, and [Deployment Options](Deployment%20Options.md) for container, Kubernetes, and systemd deployments. For known constraints, refer to [Known Limitations](Known%20Limitations.md).

## Native Packages & Homebrew (Zero Python Setup Required)

Native distro packages and Homebrew bottles include the interactive Textual TUI (`[ui]`), `vpp.1`/`vulnparse-pin.1` man pages, and `bash`/`zsh`/`fish` shell completions out of the box.

### Homebrew (macOS & Linux)

Install directly from the official [`QT-Ashley/homebrew-tap-vpp`](https://github.com/QT-Ashley/homebrew-tap-vpp):

```bash
brew install qt-ashley/tap-vpp/vulnparse-pin
```

- **Precompiled bottles:** CI-built bottles for `arm64_sequoia` (Apple Silicon macOS), `x86_64_linux`, and `arm64_linux` are hosted on [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases) for fast installation without compiling from source.
- **What is included:** Depends on Homebrew `python@3.12`, bundles the `[ui]` (`textual`) extra, and installs `vpp`, `vulnparse-pin`, `vpp.1`/`vulnparse-pin.1` man pages, and `bash`, `zsh`, and `fish` completions.

### Debian / Ubuntu / Kali (APT & `.deb`)

Add the GPG-signed APT repository (`https://pkg.vulnparse-pin.com/apt`, suite `stable`, component `main`, architectures `amd64` and `arm64`):

```bash
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkg.vulnparse-pin.com/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/vulnparse-pin.gpg
echo "deb [signed-by=/usr/share/keyrings/vulnparse-pin.gpg] https://pkg.vulnparse-pin.com/apt stable main" | sudo tee /etc/apt/sources.list.d/vulnparse-pin.list > /dev/null
sudo apt-get update
sudo apt-get install -y vulnparse-pin
```

- **Universal self-contained `.deb`:** Bundles a relocatable CPython `3.12.16` runtime and `[ui]` (`textual`) under `/opt/vulnparse-pin` so it works on any supported Debian, Ubuntu, or Kali release with zero system Python dependency conflicts.
- **Installed system paths:**
  - POSIX wrappers: `/usr/bin/vpp` and `/usr/bin/vulnparse-pin`
  - Man pages: `/usr/share/man/man1/vpp.1.gz` and `/usr/share/man/man1/vulnparse-pin.1.gz`
  - Shell completions: `/usr/share/bash-completion/completions/vpp`, `/usr/share/bash-completion/completions/vulnparse-pin`, `/usr/share/zsh/vendor-completions/_vpp`, and `/usr/share/fish/vendor_completions.d/vpp.fish`

### RHEL / Rocky / Alma / Fedora (DNF & `.rpm`)

Configure the GPG-signed RPM repository (`https://pkg.vulnparse-pin.com/rpm`) with both package and repository metadata signature checks enabled:

```bash
sudo tee /etc/yum.repos.d/vulnparse-pin.repo > /dev/null <<'EOF'
[vulnparse-pin]
name=VulnParse-Pin Repository
baseurl=https://pkg.vulnparse-pin.com/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://pkg.vulnparse-pin.com/gpg.key
EOF
sudo dnf install -y vulnparse-pin
```

- **Universal self-contained `.rpm` (`x86_64` / `aarch64`):** Ships the exact same self-contained `/opt/vulnparse-pin` CPython `3.12.16` + `[ui]` runtime, `/usr/bin/vpp` and `/usr/bin/vulnparse-pin` wrappers, man pages, and `bash`/`zsh`/`fish` completions.

### Air-Gapped Package Download & Verification

For offline or air-gapped hosts, download the `.deb` (`amd64` or `arm64`) or `.rpm` (`x86_64` or `aarch64`) package together with `SHA256SUMS` and `SHA256SUMS.asc` from [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases) (and the signing key from `https://pkg.vulnparse-pin.com/gpg.key`):

```bash
# 1. Import the release GPG key and verify the signed checksum manifest
gpg --import gpg.key
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS

# 2. (Optional, where GitHub CLI is available) Verify SLSA build provenance
gh attestation verify vulnparse-pin_2.2.0-1_amd64.deb --repo QT-Ashley/VulnParse-Pin

# 3. Install offline with zero system Python or internet access required
sudo dpkg -i vulnparse-pin_2.2.0-1_amd64.deb
# Or on RHEL / Rocky / Alma / Fedora:
sudo rpm -Uvh vulnparse-pin-2.2.0-1.x86_64.rpm
```

## Python Installation (`pipx` / `uv` / `pip`)

If you prefer installing into a Python environment instead of a native OS package:

### Requirements

- **Python 3.11 or later** (CI tests Python `3.11`, `3.12`, `3.13`, and `3.14`):

  ```bash
  python --version
  ```

### Isolated CLI Install with `pipx` or `uv`

Using [`pipx`](https://pipx.pypa.io/) or [`uv`](https://docs.astral.sh/uv/) installs `vpp` and `vulnparse-pin` in an isolated environment while placing the CLI directly on your `PATH`.

### With `pipx`

- **With interactive Textual TUI & MCP extras (`[ui,mcp]`):**

  ```bash
  pipx install "vulnparse-pin[ui,mcp]"
  ```

- **Core headless CLI & Browser Workbench (minimal dependencies; includes built-in `vpp gui` 8-tab browser workbench, stdlib `vpp mcp`, `vpp assets`, `vpp simulate`, `vpp triage`, and core ML inference):**

  ```bash
  pipx install vulnparse-pin
  ```

### With `uv`

- **With interactive Textual TUI & MCP extras (`[ui,mcp]`):**

  ```bash
  uv tool install "vulnparse-pin[ui,mcp]"
  ```

- **Core CLI & Browser Workbench (`vpp gui`) only:**

  ```bash
  uv tool install vulnparse-pin
  ```

## Alternative: Install with `pip` in a Virtual Environment

1. Create and activate a virtual environment:

   ```bash
   python -m venv .venv
   # Linux / macOS:
   source .venv/bin/activate
   # Windows PowerShell:
   # .venv\Scripts\Activate.ps1
   # Windows cmd.exe:
   # .venv\Scripts\activate.bat
   ```

2. Install VulnParse-Pin:

   ```bash
   pip install "vulnparse-pin[ui,mcp,ml]"
   ```

   Or for headless CLI-only usage:

   ```bash
   pip install vulnparse-pin
   ```

3. For local development, testing, offline ML training (`[ml-train]`), and CycloneDX SBOM generation:

   ```bash
   pip install -e ".[dev,ui,mcp,ml,ml-train,sbom]"
   ```

| Optional Extra | Packages | Purpose |
| --- | --- | --- |
| *(Core install)* | *(stdlib + core dependencies)* | Includes `vpp gui` (8-tab zero-CDN browser workbench), `vpp assets`, `vpp simulate`, `vpp triage`, stdlib `vpp mcp`, and core ML inference — **zero optional extras required** |
| `[ui]` | `textual>=2.1.0` | Interactive terminal TUI (`vpp ui`) |
| `[mcp]` | `mcp>=1.6.0` | Optional MCP SDK ecosystem interop (core `vpp mcp` also runs with pure stdlib) |
| `[ml]` | `onnxruntime>=1.20.0` (MIT) | Optional ONNX Runtime acceleration (`provider: onnx`) |
| `[ml-train]` | `scikit-learn>=1.5.0` (BSD-3-Clause) | Optional scikit-learn ML training helpers alongside pure-Python trainer |
| `[sbom]` | `cyclonedx-bom>=7.3.0` | CycloneDX SBOM generation |

## Verify Installation

Both `vpp` and `vulnparse-pin` console scripts (as well as `python -m vulnparse_pin`) are installed:

```bash
vpp --help
vpp --version
```

Or using the full command name:

```bash
vulnparse-pin --help
vulnparse-pin --version
```

Run the 100% offline bundled demo to verify DuckDB, reporting, and interactive UI wiring end-to-end:

```bash
# Headless CLI & report exports only (writes dossier, roadmap, simulator HTML, and RunManifest):
vpp demo --no-ui

# Or launch the built-in local browser GUI (works on core install):
vpp demo --gui

# Or launch the Textual terminal TUI (requires [ui] extra):
vpp demo
```

## Environment Variables

VulnParse-Pin supports the following environment variables across runtime storage, threat-intel cache integrity, API lookups, and webhook delivery:

| Environment Variable | Purpose | Default / Notes |
| --- | --- | --- |
| `VULNPARSE_PIN_PORTABLE` | Set to `1`, `true`, `yes`, `y`, or `on` to enable portable `./data` storage instead of OS user data directories | Unset (`false`); equivalent to passing `--portable` / `-P` |
| `VP_SQLITE_HMAC_KEY` | HMAC-SHA256 signing key for local SQLite threat-intel index files (`nvd_cache.sqlite3`, `epss_cache.sqlite3`, `kev_cache.sqlite3`, `ghsa_cache.sqlite3`, `osv_cache.sqlite3`, `vulncheck_euvd_cache.sqlite3`) | Unset (falls back to unsigned SHA-256 digest verification in `.sig.json`); set a shared secret for tamper-evident cache enforcement (`vpp intel status`) |
| `VP_FEED_CACHE_HMAC_KEY` | HMAC-SHA256 signing key for cached raw threat-intel feed files | Unset (falls back to SHA-256 checksum sidecar); required when verifying HMAC-signed raw feed bundles across staging and air-gapped enclaves |
| `VP_GHSA_TK` | GitHub personal access token used by online `--ghsa` enrichment lookups (configured via `enrichment.ghsa_token_env` in `config.yaml`) | Unset; falls back to `GITHUB_TOKEN` if unset or invalid |
| `GITHUB_TOKEN` | Standard GitHub Actions / CLI token fallback for online `--ghsa` lookups when `VP_GHSA_TK` is unset | Unset; increases GitHub API rate limits when querying GHSA online |
| `VP_WEBHOOK_HMAC_KEY` | HMAC-SHA256 signing secret for outbound scan-complete webhook payloads (configured via `webhook.signing_key_env` in `config.yaml`) | Unset; required when delivering signed webhooks (`--webhook-endpoint` or `webhook.enabled: true` in `config.yaml`) |
| `VP_HANDOFF_HMAC_KEY` | Default HMAC-SHA256 signing and verification key for `RemediationHandoff@1.0` payloads and Agent-PR bundles (`vpp export` / `vpp diff --verify-handoff` / `vpp mcp`) | Unset (payloads remain SHA-256 digest-verified; overridable with `--handoff-hmac-env`) |
| `VP_TRIAGE_HMAC_KEY` | Default HMAC-SHA256 signing and verification key for BOD 26-04 `TriageEvidenceManifest@1.0` forensic triage bundles (`vpp triage pack/verify`, `vpp verify`, `vpp defer --triage-manifest`, and `vpp gui`) | Unset (bundles remain SHA-256 digest-verified; overridable via `--triage-hmac-env` on CLI and paired with `--require-hmac` to enforce signatures) |
| `VULNCHECK_API_TOKEN` | Default VulnCheck API token for online VulnCheck KEV++ sync (`vpp intel sync --feed vulncheck --vulncheck-online`) | Unset (overridable via `--vulncheck-token-env`, or use offline snapshots with `--vulncheck-kev`) |
| `VP_MODEL_HMAC_KEY` | Optional HMAC-SHA256 signing/verification secret for custom or enclave ML `.sig.json` model sidecars | Unset (falls back to SHA-256 verification on `.sig.json`); set to enforce HMAC authentication on model artifacts |
| `VPP_DUCKDB_MEMORY_LIMIT` | Optional DuckDB memory cap applied when opening `.vpp.db` workspaces (for example `512MB`, `4GiB`, `12GB`) | Unset (uses DuckDB's default memory limit; validated against positive size units) |
| `VPP_DUCKDB_THREADS` | Optional DuckDB worker thread limit (`1..256`) applied when opening `.vpp.db` workspaces | Unset (uses DuckDB's default CPU thread count) |

> [!NOTE]
> If you enable `VP_SQLITE_HMAC_KEY` or `VP_FEED_CACHE_HMAC_KEY` on a workspace that previously generated unsigned SHA-256 caches, refresh or re-sync your local caches with `vpp intel sync --refresh` (or `--allow-regen` for local sidecar regeneration) so `vpp intel status` validates cleanly under the HMAC key.

## Additional Notes

- **Distribution format (`v2.0.0+`)**: Starting with `v2.1.0`, VulnParse-Pin ships as GPG-signed universal `.deb` and `.rpm` packages (via `https://pkg.vulnparse-pin.com/apt` and `https://pkg.vulnparse-pin.com/rpm`) and Homebrew bottles (`QT-Ashley/homebrew-tap-vpp`) with bundled CPython `3.12.16` and `[ui]`, alongside standard attested Python wheels and source distributions via PyPI and [GitHub Releases](https://github.com/QT-Ashley/VulnParse-Pin/releases) (`SHA256SUMS`, `SHA256SUMS.asc`, and SLSA provenance attestations), multi-arch OCI container images at `ghcr.io/qt-ashley/vulnparse-pin`, and a root source [Dockerfile](https://github.com/QT-Ashley/VulnParse-Pin/blob/main/Dockerfile) (PyInstaller `--onefile` binaries were retired after `v1.2.2`). For containerized, systemd, Kubernetes, or air-gapped deployments, see [Deployment Options](Deployment%20Options.md).
- **Support**: For questions or issues, visit [GitHub Issues](https://github.com/QT-Ashley/VulnParse-Pin/issues) or email [support@vulnparse-pin.com](mailto:support@vulnparse-pin.com).
- **Upgrades**: Review [Upgrade and Migration](Upgrade%20and%20Migration.md) before upgrading from `v1.x` to `v2.0.0`.
