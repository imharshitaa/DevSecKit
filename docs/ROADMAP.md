# Roadmap / Known Limitations

Honest list of what was deliberately scoped down rather than fabricated.

- **CSPM is a stub.** No cloud credentials/project available to build a real
  integration; `CSPMPlugin.run()` returns `[]` and logs
  `cspm: stub, no findings produced`. Real implementation would need a
  concrete cloud provider + read-only API credentials.
- **EASM is intentionally narrow.** Explicit-domain-only (never derived from
  `repo_url`), 4 passive checks (DNS resolve, TLS cert inspection, curated
  port-connect probe, HTTP security headers), capped at
  `DEVSEC_EASM_MAX_DOMAINS` domains. No subdomain enumeration (even passive
  crt.sh-style lookups), no WHOIS, no active vulnerability probing.
- **SBOM/container-image scanning** depends on a local Trivy binary or Docker
  fallback — not verified against a live binary in the authoring environment;
  best-effort, manually smoke-tested only.
- **Auto-patch scope is narrow.** SCA: `requirements.txt` and `package.json`
  only (no `go.mod`/`pyproject.toml`/Maven). IaC: a 5-entry Checkov
  `check_id` boolean-flip table. Secrets: literal value → env-var reference
  only, no secret rotation. Everything else (SAST/DAST/IAST/CSPM/EASM) stays
  plan-only by design.
- **Real GitHub PR branch/commit/push completion is not implemented.**
  `GitHubRemediator.create_pr`'s non-dry-run path still assumes a branch/
  commit exists; `dry_run=True` remains the default. Completing this needs
  real push credentials and is a stretch goal, not committed work.
- **PR-comment posting won't work on fork PRs** under the default
  `GITHUB_TOKEN` permissions in `pull_request` workflows.
  `pull_request_target` was deliberately rejected (script-injection risk from
  fork content outweighs the convenience). The severity gate itself still
  works correctly on fork PRs — only the comment step is same-repo/
  best-effort.
- **`sdk/schemas/*.json` remain documentation-grade, not runtime-enforced** —
  adding a validator would introduce the repo's first pip dependency.
- **Live GitHub Pages deployment can't be confirmed from the authoring
  environment** — only the workflow YAML's structural correctness. The user
  must push to the real `main` branch and set
  **Settings → Pages → Source → "GitHub Actions"** once (see
  [INSTALLATION.md](INSTALLATION.md)).
- **OWASP Top10:2025/ASVS/NIST SSDF crosswalk is plugin-type-level, not
  per-rule.** Mapping thousands of individual Semgrep/Checkov rule IDs to
  specific controls would itself be a fabrication risk; the crosswalk in
  [SECURITY_MODEL.md](SECURITY_MODEL.md) is intentionally coarse.
- **No new pip dependencies were introduced anywhere in this round of work.**
