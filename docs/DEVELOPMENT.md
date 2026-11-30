# Development

## Philosophy: no new pip dependencies

The repo has no `requirements.txt`/`pyproject.toml`. Every new capability
added in this round (EPSS/KEV client, SBOM, EASM, auto-patch, CI gate) uses
only the Python standard library (`urllib.request`, `json`, `socket`, `ssl`,
`difflib`, `pathlib`, `subprocess`) plus shelled-out external tools that were
already a dependency pattern in this repo (Trivy, Semgrep, Checkov, etc., via
`scanners/*.sh`). Keep it that way: before reaching for a library, check
whether stdlib already covers it.

## Local setup

```bash
git clone <this-repo>
cd DevSecKit
python3 -m unittest discover -s tests -p "test_*.py"
```

No virtualenv or install step is required to run the test suite or the CLI —
only `python3` itself. External scanner binaries are only needed to exercise
the real (non-mocked) scan paths; tests mock subprocess/network boundaries
(see [TESTING.md](TESTING.md)).

## Where things live

- `devsec_platform/` — the platform package (orchestrator, risk engine,
  plugins, API, CLI). See [ARCHITECTURE.md](ARCHITECTURE.md).
- `scanners/<type>/*.sh` — thin wrappers around external tools, local-binary
  first with a Docker fallback.
- `tests/` — one `test_*.py` per module, run via `unittest`.
- `product-page-devseckit/` — static, buildless demo site (plain HTML/CSS/ES5
  JS, no framework, no bundler).

## Adding a plugin or auto-patch category

See [PLUGIN_SDK.md](PLUGIN_SDK.md) for the plugin contract and
[SECURITY_MODEL.md](SECURITY_MODEL.md) for the auto-patch safety rules before
extending `autopatch.py` — new patch categories must stay narrow and
regex/line-scoped, never a blind rewrite.
