from __future__ import annotations

import unittest

from devsec_platform.ai_module import tag_owasp_top10_2025
from devsec_platform.schemas import Finding


def _finding(title: str, rule_id: str = "", evidence: str = "") -> Finding:
    return Finding(
        plugin_type="sast",
        tool="test",
        rule_id=rule_id,
        title=title,
        severity="HIGH",
        confidence="HIGH",
        file_path="app.py",
        line=1,
        evidence=evidence,
        remediation="fix",
    )


class OwaspTaggingTests(unittest.TestCase):
    def test_injection_keyword_matches(self) -> None:
        tag = tag_owasp_top10_2025(_finding("SQL Injection in query builder"))
        self.assertEqual(tag, "A03:2025-Injection")

    def test_secret_keyword_matches_crypto_failures(self) -> None:
        tag = tag_owasp_top10_2025(_finding("Hardcoded secret detected", evidence="api key leaked"))
        self.assertEqual(tag, "A04:2025-Cryptographic Failures")

    def test_no_keyword_match_returns_none(self) -> None:
        tag = tag_owasp_top10_2025(_finding("Unrelated informational finding"))
        self.assertIsNone(tag)

    def test_cve_evidence_matches_vulnerable_components(self) -> None:
        tag = tag_owasp_top10_2025(_finding("Vulnerable package", evidence="CVE-2024-12345 affects flask"))
        self.assertEqual(tag, "A06:2025-Vulnerable and Outdated Components")


if __name__ == "__main__":
    unittest.main()
