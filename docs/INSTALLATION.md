# Installation

DevSecKit is pure-stdlib Python plus shelled-out security tools — no
`requirements.txt`/`pyproject.toml`, no pip install step for the platform
itself.

## Requirements

- Python 3.10+
- Optional, for real scans: `semgrep`, `trivy`, `gitleaks`, `trufflehog`,
  `checkov`, `zap` (or `docker`, used as a fallback runner by several
  `scanners/*.sh` wrappers when the local binary is missing)
- `git` (for remote `repo_url` targets)

## Setup

```bash
git clone <this-repo>
cd DevSecKit
chmod +x run devseckit
export PATH="$PWD:$PATH"   # zsh/bash; use `set -gx PATH (pwd) $PATH` for fish
```

Run the legacy interactive scanner:

```bash
run devseckit
```

Run the platform API:

```bash
export DEVSEC_API_TOKEN='change-me'
python3 -m devsec_platform.api
```

Run the platform CLI directly (no API server needed):

```bash
python3 -m devsec_platform.cli --event pr --repo https://github.com/WebGoat/WebGoat
```

## GitHub Pages demo (manual one-time step)

The `pages-deploy` workflow publishes `product-page-devseckit/` automatically
on every push to `main`, but GitHub Pages must be pointed at Actions once:

**Settings → Pages → Source → "GitHub Actions"**

Until that's set, the workflow runs but nothing is published. After it's
set, the demo is live at
`https://imharshitaa.github.io/DevSecKit/product-page-devseckit/`.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `DEVSEC_API_TOKEN` | *(required)* | Bearer token for `/api/*` |
| `DEVSEC_API_ALLOW_LOCAL_PATHS` | `0` | Allow local filesystem `repo_url` targets over the API |
| `DEVSEC_EPSS_TTL_HOURS` | `24` | EPSS cache freshness window |
| `DEVSEC_KEV_TTL_HOURS` | `24` | CISA KEV cache freshness window |
| `DEVSEC_EPSS_MAX_CVES` | `300` | Cap on CVEs looked up per scan |
| `DEVSEC_THREAT_INTEL_OFFLINE` | `0` | Skip EPSS/KEV network calls entirely |
| `DEVSEC_EASM_MAX_DOMAINS` | `5` | Cap on caller-supplied EASM domains |
| `DEVSEC_EASM_TIMEOUT_SECONDS` | `5` | Per-check timeout for EASM probes |
| `DEVSEC_CI_FAIL_SEVERITY` | `HIGH` | Severity threshold for the CI gate |
| `DEVSEC_CI_ENFORCE` | `0` | `1` makes the CI gate exit non-zero on breach |
| `DEVSEC_RUN_LIVE_NETWORK_TESTS` | `0` | Opt-in to the one live EPSS/KEV test |
