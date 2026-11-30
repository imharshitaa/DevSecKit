from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from devsec_platform.parsers import parse_trivy_report
from devsec_platform.schemas import CVE_PATTERN, Finding, RemediationPlan, UnifiedRisk


class CvePatternTests(unittest.TestCase):
    def test_matches_real_cve_ids(self) -> None:
        self.assertTrue(CVE_PATTERN.match("CVE-2024-24786"))
        self.assertTrue(CVE_PATTERN.match("CVE-1999-0001"))

    def test_rejects_non_cve_advisory_ids(self) -> None:
        self.assertIsNone(CVE_PATTERN.match("GHSA-xxxx-yyyy-zzzz"))
        self.assertIsNone(CVE_PATTERN.match("DLA-1234-1"))
        self.assertIsNone(CVE_PATTERN.match("trivy.vuln"))


class FindingSchemaTests(unittest.TestCase):
    def _write(self, content: dict) -> Path:
        fd, name = tempfile.mkstemp(prefix="devsec-schema-", suffix=".json")
        path = Path(name)
        path.write_text(json.dumps(content), encoding="utf-8")
        return path

    def test_finding_without_cve_id_defaults_to_none(self) -> None:
        finding = Finding(
            plugin_type="sast",
            tool="semgrep",
            rule_id="r1",
            title="t",
            severity="HIGH",
            confidence="HIGH",
            file_path="app.py",
            line=1,
            evidence="e",
            remediation="r",
        )
        self.assertIsNone(finding.cve_id)

    def test_trivy_parser_sets_cve_id_for_real_cve(self) -> None:
        path = self._write(
            {
                "Results": [
                    {
                        "Target": "requirements.txt",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2021-44228",
                                "PkgName": "log4j",
                                "InstalledVersion": "2.14.0",
                                "FixedVersion": "2.17.1",
                                "Severity": "CRITICAL",
                                "Title": "Log4Shell",
                            }
                        ],
                    }
                ]
            }
        )
        findings = parse_trivy_report(path)
        self.assertEqual(findings[0].cve_id, "CVE-2021-44228")
        self.assertEqual(findings[0].tags["package"], "log4j")
        self.assertEqual(findings[0].tags["fixed_version"], "2.17.1")
        self.assertEqual(findings[0].tags["scan_mode"], "fs")

    def test_trivy_parser_leaves_cve_id_none_for_ghsa(self) -> None:
        path = self._write(
            {
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "GHSA-xxxx-yyyy-zzzz",
                                "PkgName": "lodash",
                                "InstalledVersion": "4.17.11",
                                "FixedVersion": "4.17.21",
                                "Severity": "HIGH",
                                "Title": "Prototype pollution",
                            }
                        ],
                    }
                ]
            }
        )
        findings = parse_trivy_report(path)
        self.assertIsNone(findings[0].cve_id)

    def test_trivy_parser_tags_image_scan_mode(self) -> None:
        path = self._write(
            {
                "Results": [
                    {
                        "Target": "alpine:3.19 (alpine 3.19.1)",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-1234",
                                "PkgName": "libssl",
                                "InstalledVersion": "1.0.0",
                                "FixedVersion": "1.0.1",
                                "Severity": "HIGH",
                                "Title": "OpenSSL issue",
                            }
                        ],
                    }
                ]
            }
        )
        findings = parse_trivy_report(path, scan_mode="image")
        self.assertEqual(findings[0].tags["scan_mode"], "image")


class UnifiedRiskRemediationPlanTests(unittest.TestCase):
    def test_unified_risk_threat_intel_fields_default(self) -> None:
        risk = UnifiedRisk(
            risk_id="RISK-TEST",
            title="t",
            severity="HIGH",
            exploitability_score=5.0,
            exposure_score=5.0,
            business_impact_score=5.0,
            composite_score=5.0,
            business_service="svc",
            internet_exposed=False,
            correlated_findings=[],
            recommendation="r",
        )
        self.assertIsNone(risk.epss_max_score)
        self.assertFalse(risk.kev_listed)
        self.assertEqual(risk.cve_ids, [])

    def test_remediation_plan_auto_patch_type_defaults_none(self) -> None:
        plan = RemediationPlan(
            risk_id="RISK-TEST",
            action_type="patch",
            files_to_change=["app.py"],
            patch_summary="s",
            validation_steps=[],
        )
        self.assertIsNone(plan.auto_patch_type)


if __name__ == "__main__":
    unittest.main()
