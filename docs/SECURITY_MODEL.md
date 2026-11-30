# Security Model

This document describes DevSecKit's RBAC/guardrails model, the EASM
authorization boundary, the auto-patch rule table, and how plugin output maps
to external security standards. **None of this implies certified compliance
— it is a best-effort crosswalk over existing, real scanner output.**

## RBAC

`devsec_platform/guardrails.py::RBACEngine` is a static role → permission map:

| Role | Permissions |
|---|---|
| `security_engineer` | `scan:run`, `risk:read`, `remediate:propose` |
| `appsec_lead` | adds `remediate:apply` |
| `developer` | `scan:run`, `risk:read`, `remediate:propose` |
| `viewer` | `risk:read` only |

Every orchestrator entry point (`run`, `apply_remediation`,
`apply_and_verify_remediation`) calls `RBACEngine.authorize` before doing any
work and writes an audit event on denial.

## Guardrails (`ValidationEngine.validate_remediation_plan`)

Blocks, independent of auto-patch type: CI/CD workflow files, `.git`/`.ssh`
paths, `id_rsa`, anything matching `secrets`/`credentials`/`kubeconfig`, real
`.env*` files (while explicitly allowing `.env.example`, which the secrets
auto-patch needs to write), non-repo URLs, `/etc/` paths, patch summaries
containing shell/SQL-destructive tokens, and any path that resolves outside
`repo_root`. This runs twice during `apply_and_verify_remediation`: once
against the planned files, once against the files the patch generator
actually touched.

## EASM authorization boundary

EASM (`devsec_platform/plugins/easm_checks.py`) only ever targets domains the
caller explicitly supplies via `context.easm_domains`, plus the hostname of
`target.runtime_url` if present on the same request — never derived from
`repo_url`, never crawled, never sourced from a third party. **Only scan
domains/infrastructure you own or are explicitly authorized to test.** Capped
at `DEVSEC_EASM_MAX_DOMAINS` (default 5); checks are passive only (DNS
resolve, TLS cert read, `connect_ex` port probe, HTTP header GET) — no
exploitation, no brute force, no subdomain enumeration.

## Auto-patch rule table (IaC boolean flips)

`devsec_platform/autopatch.py::IAC_BOOLEAN_FLIPS` — the complete, exhaustive
list. A patch applies only when the finding's exact reported line matches the
unsafe value; anything else falls back to a plan-only recommendation.

| Checkov check_id | Attribute | Unsafe → Safe |
|---|---|---|
| `CKV_AWS_16` | `storage_encrypted` | `false` → `true` |
| `CKV_AWS_17` | `publicly_accessible` | `true` → `false` |
| `CKV_AWS_21` | `enabled` | `false` → `true` |
| `CKV_AWS_163` | `scan_on_push` | `false` → `true` |
| `CKV_GCP_29` | `uniform_bucket_level_access` | `false` → `true` |

SCA auto-patch supports `requirements.txt` and `package.json` only. Secrets
auto-patch substitutes the literal secret with a language-appropriate
placeholder (`os.environ[...]` / `process.env...` / `${...}`) and appends a
nameless `NAME=` entry to `.env.example`, never the real value.

## OWASP Top 10:2025 / ASVS / NIST SSDF crosswalk

Coarse, plugin-type-level mapping — not a per-rule certification. Per-rule
mapping across thousands of Semgrep/Checkov rules would itself be a fabricated
claim of precision this project doesn't have.

| `plugin_type` | Representative tool | OWASP Top 10:2025 | ASVS chapter | NIST SSDF practice |
|---|---|---|---|---|
| `sast` | Semgrep | A03:2025-Injection, A01:2025-Broken Access Control | V5 (Validation/Sanitization), V4 (Access Control) | PW.4 (Review/analyze code) |
| `sca` | Trivy (fs/image) | A06:2025-Vulnerable and Outdated Components | V14 (Configuration) | PW.4, PS.3 (Vuln response) |
| `secrets` | Gitleaks, TruffleHog | A04:2025-Cryptographic Failures | V6 (Authentication), V11 (Cryptography) | PW.4, PO.5 (Secure environments) |
| `iac` | Checkov | A02:2025-Security Misconfiguration | V14 (Configuration) | PW.4, PW.9 (Secure configuration) |
| `cspm` | — (stub, no findings) | A02:2025-Security Misconfiguration | V14 | PW.9 |
| `easm` | stdlib passive checks | A02:2025-Security Misconfiguration, A05:2025 (Insecure Design, exposure) | V14, V9 (Communications) | RV.1 (Identify vulnerabilities) |
| `dast` | OWASP ZAP | A03:2025-Injection, A07:2025 (Auth failures) | V4, V6 | PW.8 (Test executable code) |
| `iast` | ZAP-assisted | A03:2025-Injection | V5 | PW.8 |

A best-effort, deterministic keyword heuristic
(`devsec_platform/ai_module.py::tag_owasp_top10_2025`) additionally tags
individual `Finding.tags["owasp_top10_2025"]` by matching title/rule_id/
evidence text against a small keyword table. It only tags when there's a
real textual signal — findings with no match are left untagged, never
guessed.

## Known limitations

- CSPM is an honest stub (no cloud credentials available in this
  environment) — see `docs/ROADMAP.md`.
- The OWASP/ASVS/SSDF table is plugin-type granularity, not per-rule.
- The keyword tagger is a heuristic, not a certified classifier.
