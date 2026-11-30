# CLI Reference

## Legacy interactive scanner — `run devseckit`

Wizard-driven: prompts for scan target (local directory or remote git URL),
scan categories (`sast`, `sca`, `secrets`, `iac`, `dast`, `iast`, or `all`),
and a target URL if dynamic scans are selected. Writes `reports/scan_report.json`.

## Platform CLI — `python3 -m devsec_platform.cli`

```bash
python3 -m devsec_platform.cli --event pr --repo https://github.com/WebGoat/WebGoat
```

| Flag | Default | Description |
|---|---|---|
| `--event` | `pr` | `pr` \| `deploy` \| `runtime` — drives default plugin selection |
| `--repo` | — | Target repository URL or local path |
| `--runtime-url` | `""` | Target URL for DAST/IAST/EASM-adjacent checks |
| `--business-service` | `unknown` | Context label used by risk scoring |
| `--internet-exposed` | off | Boosts exposure scoring |
| `--data-classification` | `internal` | `internal` \| `confidential` \| `restricted` |
| `--known-exploits` | off | Manual known-exploit boost (independent of CISA KEV) |
| `--container-image` | `""` | Also run Trivy image-mode SCA against this ref (e.g. `alpine:3.19`) |
| `--sbom` | off | Also generate CycloneDX + SPDX SBOM reports |
| `--plugins` | *(event default)* | Comma-separated override, e.g. `sast,sca,secrets,iac` |
| `--json` | off | Print full structured JSON in addition to the terminal report |

Also runnable via the wrapper: `devseckit platform --event pr --repo <url> [same flags]`.

## CI gate script — `scripts/ci_gate.py`

```bash
python3 scripts/ci_gate.py scan-output.json
```

Reads `DEVSEC_CI_FAIL_SEVERITY` (default `HIGH`) and `DEVSEC_CI_ENFORCE`
(default `0`, warn-only) from the environment. Prints a severity table; exits
non-zero only when enforcement is on and the threshold is breached. See
[INSTALLATION.md](INSTALLATION.md) for the full environment variable list.
