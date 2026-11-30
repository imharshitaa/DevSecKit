// Deterministic Demo Mode dataset. Shapes mirror devsec_platform/schemas.py
// dataclasses (Finding, UnifiedRisk, RemediationPlan, AuditEvent) exactly so
// Connected Mode (real API responses) can reuse the same render code.
// Nothing here is random — the same data renders on every load, and every
// view that shows it carries a "Sample data" badge (see state.js + modules).

export const PLATFORM_VERSION = {
  cli: "DevSecKit CLI v1.0.0",
  platform: "DevSecKit Platform v1.0.0",
  runtime: "Python stdlib-only — no third-party runtime dependencies",
};

export const SEVERITY_WEIGHT = { CRITICAL: 10, HIGH: 8, MEDIUM: 5, LOW: 2, INFO: 1 };
export const AUTO_PATCH_TYPES = new Set(["sca_dependency_bump", "iac_boolean_flip", "secrets_env_substitution"]);

// ---------------------------------------------------------------------------
// Repositories
// ---------------------------------------------------------------------------
export const REPOS = [
  { id: "repo-payments-api", name: "payments-api", full_name: "acme-corp/payments-api", provider: "github", branch: "main", url: "https://github.com/acme-corp/payments-api", business_service: "payments", internet_exposed: true, data_classification: "confidential", environment: "prod", team: "Payments Platform", last_scan: "2026-11-29T14:32:00Z" },
  { id: "repo-web-storefront", name: "web-storefront", full_name: "acme-corp/web-storefront", provider: "github", branch: "main", url: "https://github.com/acme-corp/web-storefront", business_service: "ecommerce", internet_exposed: true, data_classification: "internal", environment: "prod", team: "Storefront", last_scan: "2026-11-29T09:05:00Z" },
  { id: "repo-infra-terraform", name: "infra-terraform", full_name: "acme-corp/infra-terraform", provider: "gitlab", branch: "main", url: "https://gitlab.com/acme-corp/infra-terraform", business_service: "platform", internet_exposed: false, data_classification: "internal", environment: "prod", team: "Platform Infra", last_scan: "2026-11-28T18:47:00Z" },
  { id: "repo-mobile-backend", name: "mobile-backend", full_name: "acme-corp/mobile-backend", provider: "github", branch: "develop", url: "https://github.com/acme-corp/mobile-backend", business_service: "mobile", internet_exposed: true, data_classification: "confidential", environment: "staging", team: "Mobile", last_scan: "2026-11-29T11:02:00Z" },
  { id: "repo-auth-service", name: "auth-service", full_name: "acme-corp/auth-service", provider: "github", branch: "main", url: "https://github.com/acme-corp/auth-service", business_service: "identity", internet_exposed: true, data_classification: "confidential", environment: "prod", team: "Identity", last_scan: "2026-11-29T07:21:00Z" },
  { id: "repo-data-pipeline", name: "data-pipeline", full_name: "acme-corp/data-pipeline", provider: "bitbucket", branch: "main", url: "https://bitbucket.org/acme-corp/data-pipeline", business_service: "analytics", internet_exposed: false, data_classification: "internal", environment: "prod", team: "Data", last_scan: "2026-11-27T16:10:00Z" },
  { id: "repo-internal-admin", name: "internal-admin-tool", full_name: "acme-corp/internal-admin-tool", provider: "github", branch: "main", url: "https://github.com/acme-corp/internal-admin-tool", business_service: "internal", internet_exposed: false, data_classification: "internal", environment: "prod", team: "Internal Tools", last_scan: "2026-11-26T12:00:00Z" },
  { id: "repo-notification-svc", name: "notification-service", full_name: "acme-corp/notification-service", provider: "github", branch: "main", url: "https://github.com/acme-corp/notification-service", business_service: "messaging", internet_exposed: true, data_classification: "internal", environment: "prod", team: "Platform Infra", last_scan: "2026-11-29T13:40:00Z" },
  { id: "repo-legacy-billing", name: "legacy-billing", full_name: "acme-corp/legacy-billing", provider: "gitlab", branch: "master", url: "https://gitlab.com/acme-corp/legacy-billing", business_service: "billing", internet_exposed: true, data_classification: "confidential", environment: "prod", team: "Payments Platform", last_scan: "2026-11-24T08:55:00Z" },
  { id: "repo-ml-inference", name: "ml-inference", full_name: "acme-corp/ml-inference", provider: "github", branch: "main", url: "https://github.com/acme-corp/ml-inference", business_service: "analytics", internet_exposed: true, data_classification: "internal", environment: "prod", team: "Data", last_scan: "2026-11-28T21:18:00Z" },
];

// ---------------------------------------------------------------------------
// Findings — templates applied deterministically across repos.
// Fields mirror devsec_platform/schemas.py Finding exactly.
// ---------------------------------------------------------------------------
const TEMPLATES = [
  { plugin_type: "secrets", tool: "gitleaks", rule_id: "generic-api-key", title: "Hardcoded database credentials", severity: "CRITICAL", confidence: "HIGH", file_path: "config/database.js", line: 14, evidence: 'const DB_PASSWORD = "sup3rSecret!"', remediation: "Move credentials to a secret manager or environment variables; rotate the exposed value.", cve_id: null },
  { plugin_type: "secrets", tool: "trufflehog", rule_id: "aws-access-key", title: "AWS access key committed to history", severity: "CRITICAL", confidence: "HIGH", file_path: "scripts/deploy.sh", line: 22, evidence: "AKIA**************** (verified active)", remediation: "Revoke the key immediately in IAM and purge it from git history.", cve_id: null },
  { plugin_type: "sca", tool: "trivy", rule_id: "CVE-2021-23337", title: "Known-vulnerable version of lodash", severity: "CRITICAL", confidence: "HIGH", file_path: "package-lock.json", line: null, evidence: "lodash 4.17.15 (fixed: 4.17.21)", remediation: "Upgrade to fixed version and verify transitive dependency path.", cve_id: "CVE-2021-23337" },
  { plugin_type: "sca", tool: "trivy", rule_id: "CVE-2022-24999", title: "Known-vulnerable version of express", severity: "HIGH", confidence: "HIGH", file_path: "package-lock.json", line: null, evidence: "express 4.17.1 (fixed: 4.17.3)", remediation: "Upgrade to fixed version and verify transitive dependency path.", cve_id: "CVE-2022-24999" },
  { plugin_type: "sast", tool: "semgrep", rule_id: "sql-injection", title: "SQL injection via unsanitized query parameter", severity: "HIGH", confidence: "HIGH", file_path: "routes/users.js", line: 52, evidence: "db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)", remediation: "Use parameterized queries and validate untrusted input.", cve_id: null },
  { plugin_type: "sast", tool: "semgrep", rule_id: "ssrf-fetch", title: "Server-side request forgery via unvalidated URL", severity: "HIGH", confidence: "MEDIUM", file_path: "services/webhook.js", line: 31, evidence: "fetch(req.body.callback_url)", remediation: "Validate and allow-list outbound destinations before making the request.", cve_id: null },
  { plugin_type: "sast", tool: "semgrep", rule_id: "insecure-deserialization", title: "Insecure deserialization of user-controlled input", severity: "HIGH", confidence: "MEDIUM", file_path: "lib/session.py", line: 47, evidence: "pickle.loads(request.cookies.get('session'))", remediation: "Switch to a safe serialization format (JSON) or sign/verify the payload.", cve_id: null },
  { plugin_type: "iac", tool: "checkov", rule_id: "CKV_DOCKER_3", title: "Dockerfile runs as root user", severity: "MEDIUM", confidence: "HIGH", file_path: "Dockerfile", line: 3, evidence: "CKV_DOCKER_3: ensure a USER instruction is set", remediation: "Add a non-root USER instruction before the container entrypoint.", cve_id: null },
  { plugin_type: "iac", tool: "checkov", rule_id: "CKV_AWS_19", title: "S3 bucket does not enforce encryption at rest", severity: "MEDIUM", confidence: "HIGH", file_path: "infra/main.tf", line: 21, evidence: "CKV_AWS_19: ensure bucket has encryption enabled", remediation: "Set server_side_encryption_configuration on the bucket resource.", cve_id: null },
  { plugin_type: "iac", tool: "checkov", rule_id: "CKV_AWS_23", title: "Security group allows unrestricted ingress on port 22", severity: "HIGH", confidence: "HIGH", file_path: "infra/network.tf", line: 9, evidence: "CKV_AWS_23: ensure no security group allows ingress 0.0.0.0/0 to port 22", remediation: "Restrict SSH ingress to a known bastion/VPN CIDR range.", cve_id: null },
  { plugin_type: "sca", tool: "trivy", rule_id: "CVE-2024-11023", title: "Known-vulnerable version of jinja2", severity: "MEDIUM", confidence: "MEDIUM", file_path: "requirements.txt", line: null, evidence: "jinja2 3.1.2 (fixed: 3.1.5)", remediation: "Upgrade to fixed version and verify transitive dependency path.", cve_id: "CVE-2024-11023" },
  { plugin_type: "dast", tool: "owasp-zap", rule_id: "missing-security-headers", title: "Missing Content-Security-Policy header", severity: "LOW", confidence: "MEDIUM", file_path: "runtime://responses", line: null, evidence: "Response headers lack Content-Security-Policy on all tested routes", remediation: "Set a restrictive CSP header at the reverse proxy or application layer.", cve_id: null },
  { plugin_type: "dast", tool: "owasp-zap", rule_id: "reflected-xss", title: "Reflected XSS in search query parameter", severity: "HIGH", confidence: "MEDIUM", file_path: "runtime:///search", line: null, evidence: "<script>alert(1)</script> reflected unescaped in response body", remediation: "HTML-encode output and apply a strict CSP as defense in depth.", cve_id: null },
  { plugin_type: "iast", tool: "iast-lite", rule_id: "tainted-flow", title: "Tainted data flow reaches logging sink", severity: "MEDIUM", confidence: "LOW", file_path: "middleware/logger.js", line: 18, evidence: "logger.info(req.body) — user input logged without redaction", remediation: "Redact sensitive fields before logging request bodies.", cve_id: null },
  { plugin_type: "easm", tool: "attack-surface-monitor", rule_id: "exposed-admin-panel", title: "Administrative panel reachable from the public internet", severity: "HIGH", confidence: "MEDIUM", file_path: "runtime://admin.internal", line: null, evidence: "admin.internal.acme-corp.dev resolves and serves a login page publicly", remediation: "Place the admin panel behind VPN/IP allow-list or a private network.", cve_id: null },
  { plugin_type: "secrets", tool: "gitleaks", rule_id: "slack-webhook", title: "Slack webhook URL committed in config", severity: "MEDIUM", confidence: "HIGH", file_path: "config/notifications.yml", line: 7, evidence: "https://hooks.slack.com/services/T000/B000/XXXXXXXX", remediation: "Move the webhook URL to environment configuration and rotate it.", cve_id: null },
];

const STATUS_CYCLE = ["open", "open", "acknowledged", "resolved"];

function buildFindings() {
  const findings = [];
  let n = 0;
  REPOS.forEach((repo, ri) => {
    // Each repo gets a deterministic subset of templates based on its index,
    // so coverage/severity mix varies by repo without any randomness.
    const count = 4 + (ri % 4); // 4..7 findings per repo
    for (let t = 0; t < count; t++) {
      const tpl = TEMPLATES[(ri * 3 + t) % TEMPLATES.length];
      n += 1;
      findings.push({
        id: `F-${String(n).padStart(3, "0")}`,
        repo_id: repo.id,
        ...tpl,
        status: STATUS_CYCLE[(ri + t) % STATUS_CYCLE.length],
        discovered_at: shiftDate(repo.last_scan, -((t + 1) * 2)),
      });
    }
  });
  return findings;
}

function shiftDate(iso, daysBack) {
  const d = new Date(iso);
  d.setUTCDate(d.getUTCDate() + daysBack);
  return d.toISOString();
}

export const FINDINGS = buildFindings();

export function findingsForRepo(repoId) {
  return FINDINGS.filter((f) => f.repo_id === repoId);
}

// ---------------------------------------------------------------------------
// Risk engine — same formula as devsec_platform/risk_engine.py, reimplemented
// client-side so Demo Mode numbers are produced by the real methodology, not
// invented. See docs/ARCHITECTURE.md / risk_engine.py for the canonical impl.
// ---------------------------------------------------------------------------
const KEV_SET = new Set(["CVE-2021-23337"]);
const EPSS_SCORES = { "CVE-2021-23337": 0.82, "CVE-2022-24999": 0.41, "CVE-2024-11023": 0.19 };

export function correlateFindings(findings, repoById) {
  const buckets = new Map();
  findings.forEach((f) => {
    const key = `${f.repo_id}::${f.rule_id}`;
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(f);
  });

  const risks = [];
  let idx = 0;
  for (const [key, group] of buckets.entries()) {
    idx += 1;
    const repo = repoById.get(group[0].repo_id);
    const maxWeight = Math.max(...group.map((f) => SEVERITY_WEIGHT[f.severity] || 1));
    const knownExploits = group.some((f) => f.severity === "CRITICAL");
    const cveIds = [...new Set(group.map((f) => f.cve_id).filter(Boolean))];
    const kevListed = cveIds.some((c) => KEV_SET.has(c));
    const epssMax = Math.max(0, ...cveIds.map((c) => EPSS_SCORES[c] || 0));

    const exploitBoost = Math.max(knownExploits ? 1.2 : 0, kevListed ? 2.5 : 0);
    const epssBoost = epssMax * 1.5;
    const exploitability = Math.min(10, maxWeight * 0.9 + exploitBoost + epssBoost);

    const distinctPluginTypes = new Set(group.map((f) => f.plugin_type)).size;
    const exposure = Math.min(10, 4.0 + distinctPluginTypes * 2.0 + (repo.internet_exposed ? 1.2 : 0));

    const sensitive = repo.data_classification === "confidential";
    const businessImpact = Math.min(10, maxWeight * 0.7 + 1.2 * group.length + (sensitive ? 1.0 : 0));

    const composite = exploitability * 0.4 + exposure * 0.25 + businessImpact * 0.35;
    const severity = composite >= 8.5 ? "CRITICAL" : composite >= 7.0 ? "HIGH" : composite >= 4.5 ? "MEDIUM" : "LOW";

    const dominant = group[0];
    risks.push({
      risk_id: `RISK-${repo.id.slice(5, 9).toUpperCase()}-${String(idx).padStart(3, "0")}`,
      title: dominant.title,
      severity,
      exploitability_score: round1(exploitability),
      exposure_score: round1(exposure),
      business_impact_score: round1(businessImpact),
      composite_score: round1(composite),
      business_service: repo.business_service,
      internet_exposed: repo.internet_exposed,
      repo_id: repo.id,
      correlated_findings: group.map((f) => ({ id: f.id, plugin_type: f.plugin_type, tool: f.tool, file_path: f.file_path, line: f.line })),
      recommendation: `${dominant.remediation} Prioritized as ${severity} (composite=${round1(composite)}).`,
      epss_max_score: epssMax || null,
      kev_listed: kevListed,
      cve_ids: cveIds,
      dominant_plugin_type: dominant.plugin_type,
    });
  }
  return risks.sort((a, b) => b.composite_score - a.composite_score);
}

function round1(n) { return Math.round(n * 100) / 100; }

const repoById = new Map(REPOS.map((r) => [r.id, r]));
export const RISKS = correlateFindings(FINDINGS, repoById);

export function risksForRepo(repoId) {
  return RISKS.filter((r) => r.repo_id === repoId);
}

// ---------------------------------------------------------------------------
// Remediation plans — derived from risks, honest about auto-patch scope
// (only sca_dependency_bump / iac_boolean_flip / secrets_env_substitution
// have a real auto-patch generator in devsec_platform/autopatch.py).
// ---------------------------------------------------------------------------
const PLAN_STATUS_CYCLE = ["proposed", "approved", "applied", "proposed", "rejected"];

function autoPatchTypeFor(pluginType) {
  if (pluginType === "sca") return "sca_dependency_bump";
  if (pluginType === "iac") return "iac_boolean_flip";
  if (pluginType === "secrets") return "secrets_env_substitution";
  return null;
}

export const REMEDIATION_PLANS = RISKS.map((risk, i) => {
  const autoPatchType = autoPatchTypeFor(risk.dominant_plugin_type);
  const files = [...new Set(risk.correlated_findings.map((f) => f.file_path))];
  return {
    risk_id: risk.risk_id,
    repo_id: risk.repo_id,
    action_type: "github_pr",
    files_to_change: files,
    patch_summary: `Remediate "${risk.title}" across ${files.length} file(s) flagged by ${risk.dominant_plugin_type}.`,
    validation_steps: [
      "Re-run the originating scanner plugin against the patched branch.",
      "Confirm the rule_id no longer appears in the follow-up scan.",
      "Request review from the owning team before merge.",
    ],
    safe_to_auto_apply: autoPatchType != null && risk.severity === "MEDIUM",
    auto_patch_type: autoPatchType,
    status: PLAN_STATUS_CYCLE[i % PLAN_STATUS_CYCLE.length],
  };
});

export function plansForRepo(repoId) {
  return REMEDIATION_PLANS.filter((p) => p.repo_id === repoId);
}

// ---------------------------------------------------------------------------
// Security pipelines — CI/CD run history, mirrors scripts/ci_gate.py semantics
// (fails the gate when CRITICAL/HIGH findings are present and enforcement is on).
// ---------------------------------------------------------------------------
const EVENT_CYCLE = ["pr", "deploy", "runtime"];
export const PIPELINE_RUNS = [];
(function buildPipelines() {
  let n = 0;
  REPOS.forEach((repo, ri) => {
    const repoFindings = findingsForRepo(repo.id);
    for (let run = 0; run < 3; run++) {
      n += 1;
      const eventType = EVENT_CYCLE[(ri + run) % EVENT_CYCLE.length];
      const windowFindings = repoFindings.filter((_, i2) => i2 % 3 === run);
      const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
      windowFindings.forEach((f) => { if (severityCounts[f.severity] != null) severityCounts[f.severity] += 1; });
      const gateEnforced = ri % 2 === 0;
      const gateFailed = gateEnforced && (severityCounts.CRITICAL > 0 || severityCounts.HIGH > 0);
      PIPELINE_RUNS.push({
        id: `PIPE-${String(n).padStart(3, "0")}`,
        repo_id: repo.id,
        event_type: eventType,
        status: gateFailed ? "failed" : "passed",
        gate_enforced: gateEnforced,
        started_at: shiftDate(repo.last_scan, -(run * 4 + 1)),
        duration_seconds: 48 + run * 17 + ri * 3,
        executed_plugins: [...new Set(windowFindings.map((f) => f.plugin_type))],
        findings_introduced: windowFindings.length,
        severity_counts: severityCounts,
        branch: repo.branch,
        triggered_by: eventType === "pr" ? "pull_request" : eventType === "deploy" ? "push:main" : "scheduled",
      });
    }
  });
})();

export function pipelinesForRepo(repoId) {
  return PIPELINE_RUNS.filter((p) => p.repo_id === repoId).sort((a, b) => new Date(b.started_at) - new Date(a.started_at));
}

// ---------------------------------------------------------------------------
// Integrations / plugins — reflects the real builtin_plugins() registry.
// ---------------------------------------------------------------------------
export const INTEGRATIONS = [
  { id: "sast-semgrep", type: "sast", tool: "Semgrep", status: "implemented", description: "Static application security testing across JS/TS/Python/Go rule packs.", supported_scan_types: ["pr", "deploy"], script: "scanners/sast/semgrep.sh" },
  { id: "sca-trivy", type: "sca", tool: "Trivy", status: "implemented", description: "Software composition analysis for dependency and container-image CVEs; also generates CycloneDX/SPDX SBOMs.", supported_scan_types: ["pr", "deploy"], script: "scanners/sca/trivy.sh" },
  { id: "secrets-gitleaks", type: "secrets", tool: "Gitleaks", status: "implemented", description: "Regex/entropy-based secret detection across the working tree and git history.", supported_scan_types: ["pr", "deploy", "runtime"], script: "scanners/secrets/gitleaks.sh" },
  { id: "secrets-trufflehog", type: "secrets", tool: "TruffleHog", status: "implemented", description: "Verified-credential secret scanning (confirms live API keys where possible).", supported_scan_types: ["pr", "deploy"], script: "scanners/secrets/trufflehog.sh" },
  { id: "iac-checkov", type: "iac", tool: "Checkov", status: "implemented", description: "Infrastructure-as-code misconfiguration scanning for Terraform/CloudFormation/Kubernetes manifests.", supported_scan_types: ["pr", "deploy"], script: "scanners/iac/checkov.sh" },
  { id: "dast-zap", type: "dast", tool: "OWASP ZAP", status: "implemented", description: "Dynamic application security testing against a running target URL.", supported_scan_types: ["deploy", "runtime"], script: "scanners/dast/zap.sh" },
  { id: "iast-lite", type: "iast", tool: "IAST Lite", status: "implemented", description: "Lightweight interactive taint-flow analysis; not a full commercial IAST agent.", supported_scan_types: ["runtime"], script: "scanners/iast/iast.sh" },
  { id: "easm-monitor", type: "easm", tool: "Attack Surface Monitor", status: "implemented-scoped", description: "Passive external attack-surface checks, scoped to explicitly authorized domains only — never crawls or infers assets.", supported_scan_types: ["runtime"], script: "devsec_platform/plugins/builtin.py:EASMPlugin" },
  { id: "cspm-cloud", type: "cspm", tool: "Cloud CSPM", status: "placeholder", description: "Cloud security posture management. Honest stub pending cloud-provider credentials — produces zero findings today.", supported_scan_types: [], script: "devsec_platform/plugins/builtin.py:CSPMPlugin" },
];

// ---------------------------------------------------------------------------
// Audit log — mirrors devsec_platform/schemas.py AuditEvent.
// ---------------------------------------------------------------------------
export const AUDIT_LOG = [];
(function buildAudit() {
  let n = 0;
  REPOS.forEach((repo, ri) => {
    const plans = plansForRepo(repo.id);
    n += 1;
    AUDIT_LOG.push({ actor: "orchestrator", action: "scan.completed", resource: repo.full_name, status: "ok", message: `Scan completed for ${repo.full_name} (${findingsForRepo(repo.id).length} findings).`, timestamp: repo.last_scan });
    plans.slice(0, 1).forEach((p) => {
      n += 1;
      AUDIT_LOG.push({
        actor: ri % 2 === 0 ? "security_engineer:priya" : "appsec_lead:owen",
        action: p.status === "applied" ? "remediation.applied" : p.status === "rejected" ? "remediation.rejected" : "remediation.proposed",
        resource: `${repo.full_name}#${p.risk_id}`,
        status: p.status === "rejected" ? "blocked" : "ok",
        message: `${p.patch_summary}`,
        timestamp: shiftDate(repo.last_scan, -1),
      });
    });
  });
})();

// ---------------------------------------------------------------------------
// Aggregations for the Overview dashboard / Reports module.
// ---------------------------------------------------------------------------
export function overviewStats() {
  const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  FINDINGS.forEach((f) => { bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1; });
  const openCount = FINDINGS.filter((f) => f.status === "open").length;
  const avgScore = Math.round(REPOS.reduce((s, r) => s + repoSecurityScore(r.id), 0) / REPOS.length);
  return {
    totalFindings: FINDINGS.length,
    bySeverity,
    reposScanned: REPOS.length,
    coveragePct: Math.round((INTEGRATIONS.filter((i) => i.status.startsWith("implemented")).length / INTEGRATIONS.length) * 100),
    openRemediations: REMEDIATION_PLANS.filter((p) => p.status === "proposed" || p.status === "approved").length,
    avgSecurityScore: avgScore,
  };
}

export function repoSecurityScore(repoId) {
  const findings = findingsForRepo(repoId).filter((f) => f.status !== "resolved");
  const penalty = findings.reduce((s, f) => s + (SEVERITY_WEIGHT[f.severity] || 1), 0);
  return Math.max(5, Math.round(100 - penalty * 1.6));
}

export function severityDistribution() {
  const s = overviewStats().bySeverity;
  return [
    { label: "Critical", value: s.CRITICAL, color: "var(--sev-critical)" },
    { label: "High", value: s.HIGH, color: "var(--sev-high)" },
    { label: "Medium", value: s.MEDIUM, color: "var(--sev-medium)" },
    { label: "Low", value: s.LOW, color: "var(--sev-low)" },
    { label: "Info", value: s.INFO, color: "var(--sev-info)" },
  ].filter((d) => d.value > 0);
}

export function scannerDistribution() {
  const counts = {};
  FINDINGS.forEach((f) => { counts[f.tool] = (counts[f.tool] || 0) + 1; });
  return Object.entries(counts)
    .map(([label, value]) => ({ label, value, color: "var(--accent-blue)" }))
    .sort((a, b) => b.value - a.value);
}

const TREND_WEEKS = ["Oct 5", "Oct 12", "Oct 19", "Oct 26", "Nov 2", "Nov 9", "Nov 16", "Nov 23"];
export function vulnerabilityTrend() {
  // Deterministic synthetic weekly series shaped like a backlog that is
  // slowly being worked down, anchored to the current totals in the final week.
  const final = overviewStats().bySeverity;
  const series = (key, startMult) => TREND_WEEKS.map((_, i) => {
    const base = final[key] || 0;
    const t = i / (TREND_WEEKS.length - 1);
    return Math.max(0, Math.round(base * (startMult - (startMult - 1) * t)));
  });
  return [
    { label: "Critical", color: "var(--sev-critical)", points: series("CRITICAL", 1.6) },
    { label: "High", color: "var(--sev-high)", points: series("HIGH", 1.4) },
    { label: "Medium", color: "var(--sev-medium)", points: series("MEDIUM", 1.2) },
    { label: "Low", color: "var(--sev-low)", points: series("LOW", 1.1) },
  ];
}
export { TREND_WEEKS };

export function repoHealthRows() {
  return REPOS.map((r) => ({
    ...r,
    security_score: repoSecurityScore(r.id),
    risk_level: riskLevelForScore(repoSecurityScore(r.id)),
    open_findings: findingsForRepo(r.id).filter((f) => f.status !== "resolved").length,
    scanners_coverage: [...new Set(findingsForRepo(r.id).map((f) => f.plugin_type))],
  }));
}

export function riskLevelForScore(score) {
  if (score < 50) return "CRITICAL";
  if (score < 65) return "HIGH";
  if (score < 80) return "MEDIUM";
  return "LOW";
}

export function recentScanActivity(limit = 8) {
  return [...REPOS]
    .sort((a, b) => new Date(b.last_scan) - new Date(a.last_scan))
    .slice(0, limit)
    .map((r) => ({ repo: r, findingsCount: findingsForRepo(r.id).length }));
}
