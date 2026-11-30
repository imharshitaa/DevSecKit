from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from ci_gate import evaluate  # noqa: E402


def _scan_output(severities: list[str]) -> dict:
    return {"unified_risks": [{"severity": s} for s in severities]}


class CiGateTests(unittest.TestCase):
    def test_no_risks_does_not_breach(self) -> None:
        result = evaluate(_scan_output([]), fail_severity="HIGH")
        self.assertFalse(result["breached"])
        self.assertEqual(result["total"], 0)

    def test_high_breaches_high_threshold(self) -> None:
        result = evaluate(_scan_output(["HIGH", "LOW"]), fail_severity="HIGH")
        self.assertTrue(result["breached"])
        self.assertEqual(result["breach_severities"], ["HIGH"])

    def test_medium_does_not_breach_high_threshold(self) -> None:
        result = evaluate(_scan_output(["MEDIUM", "LOW"]), fail_severity="HIGH")
        self.assertFalse(result["breached"])

    def test_critical_breaches_high_threshold_too(self) -> None:
        result = evaluate(_scan_output(["CRITICAL"]), fail_severity="HIGH")
        self.assertTrue(result["breached"])
        self.assertIn("CRITICAL", result["breach_severities"])

    def test_counts_are_tallied_per_severity(self) -> None:
        result = evaluate(_scan_output(["HIGH", "HIGH", "LOW"]), fail_severity="CRITICAL")
        self.assertEqual(result["counts"]["HIGH"], 2)
        self.assertEqual(result["counts"]["LOW"], 1)
        self.assertFalse(result["breached"])


if __name__ == "__main__":
    unittest.main()
