from __future__ import annotations

import unittest

from devsec_platform.risk_engine import correlate_findings
from devsec_platform.schemas import Finding


class RiskEngineTests(unittest.TestCase):
    def test_risk_scoring_uses_context(self) -> None:
        finding = Finding(
            plugin_type="sast",
            tool="semgrep",
            rule_id="python.sqli",
            title="SQL injection",
            severity="HIGH",
            confidence="HIGH",
            file_path="app.py",
            line=10,
            evidence="query = f\"...\"",
            remediation="Use parameterized queries",
        )
        risks = correlate_findings(
            [finding],
            {
                "internet_exposed": True,
                "known_exploits": True,
                "data_classification": "confidential",
                "business_service": "payments",
            },
        )
        self.assertEqual(len(risks), 1)
        self.assertGreaterEqual(risks[0].composite_score, 7.0)
        self.assertEqual(risks[0].business_service, "payments")

    def test_duplicate_rule_id_findings_correlate_into_one_risk(self) -> None:
        shared_rule = Finding(
            plugin_type="sast",
            tool="semgrep",
            rule_id="python.sqli",
            title="SQL injection",
            severity="HIGH",
            confidence="HIGH",
            file_path="app.py",
            line=10,
            evidence="query = f\"...\"",
            remediation="Use parameterized queries",
        )
        same_rule_other_file = Finding(
            plugin_type="sast",
            tool="semgrep",
            rule_id="python.sqli",
            title="SQL injection",
            severity="MEDIUM",
            confidence="HIGH",
            file_path="other.py",
            line=22,
            evidence="query = f\"...\"",
            remediation="Use parameterized queries",
        )
        unrelated = Finding(
            plugin_type="secrets",
            tool="gitleaks",
            rule_id="generic-api-key",
            title="Hardcoded API key",
            severity="HIGH",
            confidence="HIGH",
            file_path="config.py",
            line=5,
            evidence="API_KEY = '...'",
            remediation="Rotate and move to a secret manager",
        )
        risks = correlate_findings([shared_rule, same_rule_other_file, unrelated], {})
        self.assertEqual(len(risks), 2)

        sqli_risk = next(r for r in risks if r.title == "SQL injection")
        self.assertEqual(len(sqli_risk.correlated_findings), 2)
        correlated_files = {f["file_path"] for f in sqli_risk.correlated_findings}
        self.assertEqual(correlated_files, {"app.py", "other.py"})

    def _sca_finding(self, cve_id: str) -> Finding:
        return Finding(
            plugin_type="sca",
            tool="trivy",
            rule_id=cve_id,
            title="Vulnerable dependency",
            severity="MEDIUM",
            confidence="HIGH",
            file_path="requirements.txt",
            line=None,
            evidence="pkg 1.0.0",
            remediation="Upgrade",
            cve_id=cve_id,
        )

    def test_kev_listing_boosts_exploitability_above_manual_flag(self) -> None:
        finding = self._sca_finding("CVE-2021-44228")

        manual_only = correlate_findings([finding], {"known_exploits": True})
        kev_listed = correlate_findings(
            [finding], {}, threat_intel={"epss": {}, "kev": {"CVE-2021-44228"}}
        )

        self.assertGreater(kev_listed[0].exploitability_score, manual_only[0].exploitability_score)
        self.assertTrue(kev_listed[0].kev_listed)
        self.assertEqual(kev_listed[0].cve_ids, ["CVE-2021-44228"])

    def test_epss_present_without_kev_increases_exploitability_but_not_kev_listed(self) -> None:
        finding = self._sca_finding("CVE-2024-00001")
        baseline = correlate_findings([finding], {})
        with_epss = correlate_findings(
            [finding],
            {},
            threat_intel={"epss": {"CVE-2024-00001": {"epss": 0.9, "percentile": 0.95}}, "kev": set()},
        )

        self.assertGreater(with_epss[0].exploitability_score, baseline[0].exploitability_score)
        self.assertFalse(with_epss[0].kev_listed)
        self.assertAlmostEqual(with_epss[0].epss_max_score, 0.9)

    def test_no_threat_intel_defaults_to_none_and_false(self) -> None:
        finding = self._sca_finding("CVE-2024-00002")
        risks = correlate_findings([finding], {})
        self.assertIsNone(risks[0].epss_max_score)
        self.assertFalse(risks[0].kev_listed)


if __name__ == "__main__":
    unittest.main()
