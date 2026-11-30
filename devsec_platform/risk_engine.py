from __future__ import annotations

from hashlib import sha1

from devsec_platform.schemas import Finding, UnifiedRisk


SEVERITY_WEIGHT = {
    "CRITICAL": 10,
    "HIGH": 8,
    "MEDIUM": 5,
    "LOW": 2,
    "INFO": 1,
}

# Manual `context.known_exploits` flag is a coarse, caller-asserted signal.
# CISA KEV listing means confirmed active exploitation in the wild, so it
# outranks the manual flag rather than stacking with it. EPSS is a continuous
# 0..1 probability, scaled additively so a high score nudges exploitability
# up without ever dominating a KEV hit.
MANUAL_KNOWN_EXPLOIT_BOOST = 1.2
KEV_BOOST = 2.5
EPSS_WEIGHT = 1.5


def _normalize_severity(sev: str) -> str:
    return sev.upper() if sev else "MEDIUM"


def correlate_findings(
    findings: list[Finding],
    context: dict | None = None,
    threat_intel: dict | None = None,
) -> list[UnifiedRisk]:
    context = context or {}
    threat_intel = threat_intel or {}
    epss_by_cve: dict[str, dict] = threat_intel.get("epss") or {}
    kev_cves: set[str] = threat_intel.get("kev") or set()

    business_service = str(context.get("business_service", "unknown"))
    internet_exposed = bool(context.get("internet_exposed", False))
    critical_data = str(context.get("data_classification", "internal")).lower() in {"restricted", "confidential"}
    known_exploits = bool(context.get("known_exploits", False))

    grouped: dict[str, list[Finding]] = {}
    for f in findings:
        key = f.rule_id or f.title
        grouped.setdefault(key, []).append(f)

    risks: list[UnifiedRisk] = []
    for key, bucket in grouped.items():
        max_weight = max(SEVERITY_WEIGHT.get(_normalize_severity(f.severity), 5) for f in bucket)

        bucket_cves = sorted({f.cve_id for f in bucket if f.cve_id})
        kev_listed = any(cve in kev_cves for cve in bucket_cves)
        bucket_epss_scores = [epss_by_cve[cve]["epss"] for cve in bucket_cves if cve in epss_by_cve]
        epss_max_score = max(bucket_epss_scores) if bucket_epss_scores else None

        exploit_boost = max(
            MANUAL_KNOWN_EXPLOIT_BOOST if known_exploits else 0.0,
            KEV_BOOST if kev_listed else 0.0,
        )
        epss_boost = (epss_max_score or 0.0) * EPSS_WEIGHT

        exploitability = min(10.0, (max_weight * 0.9) + exploit_boost + epss_boost)
        exposure_base = 4.0 + len({f.plugin_type for f in bucket}) * 2.0
        exposure = min(10.0, exposure_base + (1.2 if internet_exposed else 0))
        business_impact = min(10.0, (max_weight * 0.7) + (1.2 * len(bucket)) + (1.0 if critical_data else 0))
        composite = round((exploitability * 0.4) + (exposure * 0.25) + (business_impact * 0.35), 2)

        severity = "LOW"
        if composite >= 8.5:
            severity = "CRITICAL"
        elif composite >= 7.0:
            severity = "HIGH"
        elif composite >= 4.5:
            severity = "MEDIUM"

        title = bucket[0].title
        risk_id = "RISK-" + sha1((key + title).encode("utf-8")).hexdigest()[:10].upper()

        risks.append(
            UnifiedRisk(
                risk_id=risk_id,
                title=title,
                severity=severity,
                exploitability_score=round(exploitability, 2),
                exposure_score=round(exposure, 2),
                business_impact_score=round(business_impact, 2),
                composite_score=composite,
                business_service=business_service,
                internet_exposed=internet_exposed,
                correlated_findings=[
                    {
                        "plugin_type": f.plugin_type,
                        "tool": f.tool,
                        "file_path": f.file_path,
                        "line": f.line,
                        "severity": f.severity,
                        "rule_id": f.rule_id,
                        "evidence": f.evidence,
                        "tags": dict(f.tags),
                        "cve_id": f.cve_id,
                    }
                    for f in bucket
                ],
                recommendation="Prioritize remediation in CI and enforce blocking policy for critical/high risks.",
                epss_max_score=round(epss_max_score, 4) if epss_max_score is not None else None,
                kev_listed=kev_listed,
                cve_ids=bucket_cves,
            )
        )

    return sorted(risks, key=lambda r: r.composite_score, reverse=True)
