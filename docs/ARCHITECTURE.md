# DevSecKit Platform Architecture

## 1) Plugin SDK

DevSecKit uses a standard plugin contract for SAST, SCA, Secrets, IaC, CSPM, EASM, DAST, IAST.

- Input schema: `sdk/schemas/scan-request.schema.json`
- Output schema: `sdk/schemas/finding.schema.json`
- Unified risk schema: `sdk/schemas/unified-risk.schema.json`

Plugin contract (Python):

- Implement `SecurityPlugin` in [devsec_platform/plugins/base.py](../devsec_platform/plugins/base.py).
- Register plugin in [devsec_platform/plugins/registry.py](../devsec_platform/plugins/registry.py).

Node plugin examples:

- [examples/node-plugin/trivy-sca-plugin.js](../examples/node-plugin/trivy-sca-plugin.js)
- [examples/node-plugin/server.js](../examples/node-plugin/server.js)

## 2) Orchestrator (Rule-based + AI-assisted)

Main orchestrator: [devsec_platform/orchestrator.py](../devsec_platform/orchestrator.py)

Execution logic:

1. Rule-based defaults by event:
   - `pr`: `sast, sca, secrets, iac`
   - `deploy`: adds `cspm, easm`
   - `runtime`: `iast, dast, cspm, easm, secrets`
2. AI-assisted plugin suggestion from context (`changed_files`, `internet_exposed`, etc).
3. Resolve target path (local directory or shallow git clone).
4. Execute plugins in parallel with hard subprocess timeouts and isolated temporary output directories.
5. Parse tool-native reports and validate findings against SDK schema rules.

## 3) Risk Engine

Risk correlation: [devsec_platform/risk_engine.py](../devsec_platform/risk_engine.py)

Unified risk object scoring:

- Exploitability score (0-10)
- Exposure score (0-10)
- Business impact score (0-10)
- Composite score (weighted)

Context-aware modifiers include:

- `internet_exposed`
- `data_classification`
- `known_exploits`
- `business_service`

## 4) AI Module

AI insights module: [devsec_platform/ai_module.py](../devsec_platform/ai_module.py)

Produces structured JSON:

- Summary
- Probable root cause
- Fix suggestions
- Confidence

## 5) Auto-remediation

Remediation planning: [devsec_platform/remediation.py](../devsec_platform/remediation.py)

Capabilities:

- Generate remediation plans for high/critical/medium risks.
- Build GitHub PR intent and optional `gh pr create` execution.
- Support dry-run preview for safe integration.

## 6) Guardrails

Guardrail modules:

- RBAC: [devsec_platform/guardrails.py](../devsec_platform/guardrails.py)
- Audit logging: [devsec_platform/audit.py](../devsec_platform/audit.py)
- Plan validation before remediation apply.
- API token authentication is required for `/api/*` endpoints.
- Auto-remediation apply is blocked unless plan is explicitly marked safe and passes strict path/type checks.

RBAC permissions:

- `scan:run`
- `risk:read`
- `remediate:propose`
- `remediate:apply`

Audit log file:

- `reports/audit/devsec_platform_audit_YYYYMMDD.log`

## 7) Threat intelligence (EPSS / CISA KEV)

[devsec_platform/threat_intel.py](../devsec_platform/threat_intel.py) fetches
live EPSS scores (api.first.org) and the CISA Known Exploited Vulnerabilities
feed, each with a local JSON cache (`reports/.cache/`) and TTL
(`DEVSEC_EPSS_TTL_HOURS`, `DEVSEC_KEV_TTL_HOURS`). On network failure it falls
back to whatever cache exists; CVEs with no cached data are simply omitted
(never a synthesized score). `DEVSEC_THREAT_INTEL_OFFLINE=1` skips the network
call entirely. `UnifiedRisk.epss_max_score`/`kev_listed` feed into the
composite score via `KEV_BOOST`/`EPSS_WEIGHT` in `risk_engine.py`.

## 8) SBOM generation

[devsec_platform/sbom.py](../devsec_platform/sbom.py) runs Trivy's native
`--format cyclonedx`/`--format spdx-json` against the scanned filesystem (and
optionally a `container_image`), opt-in via `context.generate_sbom`. Output
paths land in `ScanResponse.sbom_paths`; failures report a clear reason, never
a fabricated empty success.

## 9) EASM (real, scope-limited)

[devsec_platform/plugins/easm_checks.py](../devsec_platform/plugins/easm_checks.py)
runs four passive, pure-stdlib checks (DNS resolution, TLS certificate
inspection, a curated port-connect probe, HTTP security-header check) against
domains the caller explicitly supplies via `context.easm_domains` or
`target.runtime_url` — never derived from `repo_url`, capped at
`DEVSEC_EASM_MAX_DOMAINS`. See [SECURITY_MODEL.md](SECURITY_MODEL.md) for the
authorization boundary.

## 10) Auto-remediation + verification

[devsec_platform/autopatch.py](../devsec_platform/autopatch.py) generates real
file patches for three narrow categories (SCA dependency bump, IaC boolean
flip, secrets→env-var substitution); everything else stays plan-only.
[devsec_platform/verification.py](../devsec_platform/verification.py)
genuinely re-invokes the real plugin against the patched copy and diffs
rule_id sets. `Orchestrator.apply_and_verify_remediation` wires both together,
defaulting to a temporary copy of the repo (never the caller's working tree)
unless `apply_in_place=True`. Exposed via
`POST /api/v1/remediations/apply-and-verify`.

## 11) CI/CD gate

[scripts/ci_gate.py](../scripts/ci_gate.py) is a stdlib-only severity gate
used by [.github/workflows/devsec-platform-ci.yml](../.github/workflows/devsec-platform-ci.yml)
on every PR and push to `main`, plus a second `deploy`-event scan on push.
Warn-only by default (`DEVSEC_CI_ENFORCE=0`).

## 12) Blueprint

```text
Event (PR/Deploy/Runtime)
  -> Orchestrator (rule + AI selection)
  -> Plugin execution (SAST/SCA/Secrets/IaC/CSPM/EASM/DAST/IAST)
  -> Normalized Findings (+ OWASP Top10:2025 keyword tags)
  -> Threat intel join (EPSS/KEV)
  -> Risk Correlation Engine
  -> AI Insight Engine
  -> Remediation Planner (+ auto_patch_type classification)
  -> Guardrail Validation + RBAC
  -> Optional auto-patch + re-scan verification, or GitHub PR flow
  -> REST response + audit trail + optional SBOM
```
