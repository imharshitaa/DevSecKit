from __future__ import annotations

import unittest

from devsec_platform.plugins.base import SecurityPlugin
from devsec_platform.plugins.registry import PluginRegistry
from devsec_platform.schemas import Finding, ScanRequest
from devsec_platform.verification import verify_remediation


def _finding(rule_id: str) -> Finding:
    return Finding(
        plugin_type="sca",
        tool="fake-sca",
        rule_id=rule_id,
        title=f"finding {rule_id}",
        severity="HIGH",
        confidence="HIGH",
        file_path="requirements.txt",
        line=1,
        evidence="evidence",
        remediation="remediation",
    )


class _StatefulFakePlugin(SecurityPlugin):
    """Returns different findings depending on whether the patch 'landed' --
    simulates a scanner genuinely seeing a patched vs. unpatched tree."""

    plugin_type = "sca"
    tool_name = "fake-sca"

    def __init__(self, after_findings: list[Finding]) -> None:
        self._after_findings = after_findings

    def run(self, request: ScanRequest) -> list[Finding]:
        return self._after_findings


class VerifyRemediationTests(unittest.TestCase):
    def test_resolved_and_still_present_and_new(self) -> None:
        registry = PluginRegistry()
        registry.register(_StatefulFakePlugin([_finding("still-here"), _finding("new-one")]))

        before = [_finding("still-here"), _finding("resolved-one")]
        result = verify_remediation("sca", "/tmp/doesnt-matter", before, registry=registry)

        self.assertEqual(result.plugin_type, "sca")
        self.assertEqual(result.before_count, 2)
        self.assertEqual(result.after_count, 2)
        self.assertEqual(result.resolved_rule_ids, ["resolved-one"])
        self.assertEqual(result.still_present_rule_ids, ["still-here"])
        self.assertEqual(result.new_findings_introduced, ["new-one"])

    def test_all_resolved_yields_empty_after(self) -> None:
        registry = PluginRegistry()
        registry.register(_StatefulFakePlugin([]))

        before = [_finding("resolved-a"), _finding("resolved-b")]
        result = verify_remediation("sca", "/tmp/doesnt-matter", before, registry=registry)

        self.assertEqual(result.after_count, 0)
        self.assertEqual(sorted(result.resolved_rule_ids), ["resolved-a", "resolved-b"])
        self.assertEqual(result.still_present_rule_ids, [])
        self.assertEqual(result.new_findings_introduced, [])

    def test_unknown_plugin_type_raises(self) -> None:
        registry = PluginRegistry()
        with self.assertRaises(ValueError):
            verify_remediation("not-a-real-type", "/tmp", [], registry=registry)

    def test_defaults_to_real_plugin_registry_when_none_given(self) -> None:
        # No registry passed -- verify_remediation must construct its own
        # real PluginRegistry rather than requiring the caller to always pass one.
        result = verify_remediation("cspm", "/tmp/doesnt-matter", [])
        self.assertEqual(result.plugin_type, "cspm")
        self.assertEqual(result.after_count, 0)


if __name__ == "__main__":
    unittest.main()
