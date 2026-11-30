# DevSecKit

DevSecKit is a terminal-first DevSecOps toolkit with two layers:

1. Existing scanner CLI (`run devseckit`) for practical repo scanning.
2. New extensible security platform (`devsec_platform`) with plugin SDK, orchestrator, risk engine, AI insights, and remediation workflow.

## Quick Start

- GitHub Pages demo: `https://imharshitaa.github.io/DevSecKit/product-page-devseckit/`

After cloning:

```bash
chmod +x run devseckit
```

For `fish` (current terminal session):

```fish
set -gx PATH (pwd) $PATH
```

For `zsh`/`bash` (current terminal session):

```bash
export PATH="$PWD:$PATH"
```

Run scanner CLI:

```bash
run devseckit
```

Output:

- Terminal report
- One JSON report file: `reports/scan_report.json`

Run platform API:

```bash
python3 -m devsec_platform.api
```

Demo page:

- [https://imharshitaa.github.io/DevSecKit/product-page-devseckit/](https://imharshitaa.github.io/DevSecKit/product-page-devseckit/)

## Platform Capabilities

- Plugin SDK with normalized schemas for `sast`, `sca`, `secrets`, `iac`, `cspm`, `easm`, `dast`, `iast`
- Rule-based + AI-assisted orchestration by events: `pr`, `deploy`, `runtime`
- Real scanner-backed plugin adapters (Semgrep, Trivy, Gitleaks, TruffleHog, Checkov, ZAP, IAST-lite); EASM runs real passive checks against caller-authorized domains only; CSPM remains an honest stub (see [docs/ROADMAP.md](docs/ROADMAP.md))
- Parallel scan execution with per-plugin hard timeouts and isolated temporary report directories
- Risk correlation engine enriched with live EPSS scores + CISA KEV status (cached, with graceful offline fallback)
- Risk correlation engine with unified risk object:
  - exploitability score
  - exposure score
  - business impact score
  - composite score (now boosted by EPSS/KEV signal)
- Container image scanning (Trivy image mode) and SBOM generation (CycloneDX + SPDX) via `--container-image`/`--sbom`
- AI module for context-aware vulnerability analysis, fix suggestions, and best-effort OWASP Top10:2025 tagging
- Auto-remediation planner with real, scope-limited patch generation (SCA bump / IaC boolean flip / secrets-to-env) plus genuine before/after re-scan verification, in addition to GitHub PR preview/creation hooks
- Guardrails: RBAC, audit logs, remediation validation
- CI/CD severity gate (`scripts/ci_gate.py`) with PR comment + deploy-event gating, warn-only by default

## Folder Structure

```text
DevSecKit/
├── run                                    # preferred scanner launcher command
├── devseckit                              # scanner launcher wrapper
├── devsec                                 # legacy scanner launcher wrapper
├── devseckit.py                           # terminal scanner orchestrator
├── product-page-devseckit/
│   ├── index.html                         # static GitHub Pages demo site
│   ├── style.css                          # demo styling
│   ├── app.js                             # demo interactivity (no backend calls)
│   └── fixtures.js                        # static sample data used by the demo
├── devsec_platform/
│   ├── api.py                             # REST API server
│   ├── orchestrator.py                    # rule + AI plugin routing and execution
│   ├── risk_engine.py                     # finding correlation and scoring
│   ├── ai_module.py                       # risk analysis and plugin suggestion
│   ├── remediation.py                     # remediation plans and GitHub PR hooks
│   ├── guardrails.py                      # RBAC and validation
│   ├── audit.py                           # audit logging
│   ├── schemas.py                         # internal dataclasses and model helpers
│   └── plugins/
│       ├── base.py                        # plugin interface
│       ├── builtin.py                     # built-in plugin implementations
│       └── registry.py                    # plugin registry
├── sdk/
│   └── schemas/
│       ├── scan-request.schema.json
│       ├── finding.schema.json
│       └── unified-risk.schema.json
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── INSTALLATION.md
│   ├── CLI_REFERENCE.md
│   ├── PLUGIN_SDK.md
│   ├── SECURITY_MODEL.md
│   ├── DEVELOPMENT.md
│   ├── TESTING.md
│   ├── ROADMAP.md
│   └── PRODUCT_GUIDE.md
├── examples/
│   └── node-plugin/
│       ├── trivy-sca-plugin.js
│       ├── server.js
│       └── README.md
├── scanners/                              # tool wrappers for existing CLI
└── .github/workflows/devsec-platform-ci.yml
```

## REST API Samples

List available plugins:

```bash
curl -sS http://127.0.0.1:8787/api/v1/plugins
```

Run event-aware scan:

```bash
curl -sS -X POST http://127.0.0.1:8787/api/v1/scans \
  -H "Authorization: Bearer $DEVSEC_API_TOKEN" \
  -H 'content-type: application/json' \
  -d '{
    "event_type":"deploy",
    "target":{"repo_url":"https://github.com/OWASP/NodeGoat","environment":"prod","runtime_url":"http://localhost:3000"},
    "context":{"business_service":"payments","internet_exposed":true,"data_classification":"confidential","known_exploits":true,"changed_files":["infra/main.tf","pnpm-lock.yaml"]},
    "roles":["security_engineer"],
    "actor":"demo-user"
  }'
```

API security defaults:

- `DEVSEC_API_TOKEN` is required for all `/api/*` endpoints.
- Request must include explicit `actor` and `roles` (no privileged role defaults).

## Existing CLI Flow (`run devseckit`)

Command:

```bash
run devseckit
```

1. Choose scan target:
   - Scan local source directory
   - Scan remote directory (provide git URL)
2. Choose scan categories: `sast`, `sca`, `secrets`, `iac`, `dast`, `iast`, or `all`
3. If dynamic scans selected, provide target URL.
4. Review terminal report and one final JSON file: `reports/scan_report.json`.

Note:
- SCA in platform mode currently uses Trivy only.
- `dependencycheck.sh` is intentionally excluded until the script issue is fixed.

## Platform Terminal Report

Use terminal output directly (no API call needed):

```bash
devseckit platform --event pr --repo https://github.com/WebGoat/WebGoat
```

Options:

- `--event pr|deploy|runtime`
- `--plugins sast,sca,secrets,iac,cspm,easm,dast,iast` (optional override)
- `--internet-exposed`
- `--known-exploits`
- `--business-service <name>`
- `--data-classification internal|confidential|restricted`
- `--json` for full structured output

## Plugin SDK Contract

### Input

- Use [scan-request.schema.json](sdk/schemas/scan-request.schema.json)

### Output

- Emit findings following [finding.schema.json](sdk/schemas/finding.schema.json)

### Risk Object

- Unified risk follows [unified-risk.schema.json](sdk/schemas/unified-risk.schema.json)

## CI/CD Integration

Sample GitHub Actions workflow:

- [.github/workflows/devsec-platform-ci.yml](.github/workflows/devsec-platform-ci.yml)

It starts the API, executes a sample orchestrated scan, validates response shape,
runs the severity gate (`scripts/ci_gate.py`, warn-only by default), comments the
severity table on PRs (best-effort, same-repo only), runs a second deploy-event
scan + gate on push to `main`, and uploads artifacts.

GitHub Pages deploy workflow: [.github/workflows/pages-deploy.yml](.github/workflows/pages-deploy.yml)
(see [docs/INSTALLATION.md](docs/INSTALLATION.md) for the required one-time
Settings → Pages → Source → "GitHub Actions" step).

## Technical Blueprint

1. Event arrives (`pr`, `deploy`, `runtime`)
2. Orchestrator selects plugins with rule-based + AI augmentation
3. Plugins produce normalized findings, tagged with OWASP Top10:2025 category where matchable
4. Threat intel join (EPSS/CISA KEV) enriches findings with real exploitation signal
5. Risk engine correlates and scores into unified risks
6. AI module generates context-aware remediation guidance
7. Guardrails validate remediation and enforce RBAC
8. Optional real auto-patch + before/after re-scan verification, or GitHub PR creation, for auto-remediation
9. Audit trail stored in `reports/audit/devsec_platform_audit_YYYYMMDD.log`

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/API.md](docs/API.md) · [docs/INSTALLATION.md](docs/INSTALLATION.md)
- [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) · [docs/PLUGIN_SDK.md](docs/PLUGIN_SDK.md) · [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) · [docs/TESTING.md](docs/TESTING.md) · [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/PRODUCT_GUIDE.md](docs/PRODUCT_GUIDE.md)

## Demo Notes

The GitHub Pages demo (`product-page-devseckit/`) is a fully static site: plain HTML/CSS/vanilla JS,
no backend, no API keys, no network calls. It includes:

- An interactive terminal simulating `devseckit` commands (`help`, `--version`,
  `scan`, `platform --event pr`, `plugins list`, `risk summary`, `report show`)
  against fixed sample data in `product-page-devseckit/fixtures.js`.
- A filterable sample findings explorer, a plugin ecosystem grid, the real
  risk-scoring formula with a worked example, a remediation workflow diagram,
  and a static API request/response playground.
- A persistent notice wherever output could be mistaken for a real scan:
  *"Interactive browser demo — simulated output. Run DevSecKit locally for
  real repository scanning."*

The demo never scans a real repository, calls a real API, or opens a real
GitHub PR — every number and log line shown is a fixture.
