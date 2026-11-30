from __future__ import annotations

from devsec_platform.schemas import AIInsight, Finding, UnifiedRisk

# Best-effort, coarse keyword heuristic -- not a certified per-rule mapping.
# See docs/SECURITY_MODEL.md for the full plugin-type-level crosswalk.
OWASP_TOP10_2025_KEYWORDS: list[tuple[str, list[str]]] = [
    ("A03:2025-Injection", ["injection", "sqli", "sql injection", "command injection", "xss", "ssti"]),
    ("A01:2025-Broken Access Control", ["access control", "idor", "path traversal", "authorization", "privilege"]),
    ("A02:2025-Security Misconfiguration", ["misconfiguration", "publicly_accessible", "public bucket", "default credential", "security header"]),
    ("A04:2025-Cryptographic Failures", ["hardcoded secret", "api key", "private key", "weak crypto", "unencrypted", "storage_encrypted"]),
    ("A06:2025-Vulnerable and Outdated Components", ["cve-", "vulnerable dependency", "outdated", "known vulnerability"]),
]


def tag_owasp_top10_2025(finding: Finding) -> str | None:
    """Deterministic keyword match over title/rule_id/evidence. Returns the
    best-effort OWASP Top 10:2025 category, or None if nothing matches --
    never guesses when there's no textual signal."""
    haystack = " ".join([finding.title, finding.rule_id, finding.evidence]).lower()
    for category, keywords in OWASP_TOP10_2025_KEYWORDS:
        if any(kw in haystack for kw in keywords):
            return category
    return None


def analyze_risks(risks: list[UnifiedRisk]) -> list[AIInsight]:
    insights: list[AIInsight] = []
    for risk in risks:
        root = "Insecure configuration"
        if "injection" in risk.title.lower():
            root = "Untrusted input reaches execution/data layer without proper validation"
        elif "secret" in risk.title.lower() or "key" in risk.title.lower():
            root = "Credential handling violation in repository or configuration"

        fixes = [
            "Patch the vulnerable code/config and add regression tests.",
            "Add policy checks in CI to block recurrence.",
        ]
        if risk.severity in {"CRITICAL", "HIGH"}:
            fixes.insert(0, "Apply fix in the next release window and rotate affected credentials/tokens if applicable.")

        insights.append(
            AIInsight(
                risk_id=risk.risk_id,
                summary=f"{risk.title} is prioritized as {risk.severity} (score={risk.composite_score}).",
                probable_root_cause=root,
                fix_suggestions=fixes,
                confidence=0.82,
            )
        )
    return insights


def suggest_plugins_for_event(event_type: str, context: dict) -> list[str]:
    """
    AI-assisted augmentation over base rule routing.
    Deterministic heuristics are used here as a minimal working implementation.
    """
    suggestions: list[str] = []
    diff_files = context.get("changed_files", [])
    if isinstance(diff_files, list):
        lower_files = [str(f).lower() for f in diff_files]
        if any(f.endswith((".tf", ".yaml", ".yml", "dockerfile")) for f in lower_files):
            suggestions.append("iac")
        if any("package-lock" in f or "pnpm-lock" in f or "requirements" in f for f in lower_files):
            suggestions.append("sca")

    if event_type == "runtime":
        suggestions.extend(["dast", "iast", "easm"])
    if context.get("internet_exposed"):
        suggestions.extend(["easm", "cspm"])
    if context.get("contains_secrets"):
        suggestions.append("secrets")

    ordered = []
    for name in suggestions:
        if name not in ordered:
            ordered.append(name)
    return ordered
