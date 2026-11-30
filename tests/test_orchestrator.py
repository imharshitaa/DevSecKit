from __future__ import annotations

import filecmp
import shutil
import tempfile
import unittest
from pathlib import Path

from devsec_platform.orchestrator import Orchestrator
from devsec_platform.plugins.base import SecurityPlugin
from devsec_platform.plugins.registry import PluginRegistry
from devsec_platform.schemas import Finding, RemediationPlan, ScanRequest, ScanTarget, UnifiedRisk


class OrchestratorSelectionTests(unittest.TestCase):
    def test_plugin_selection_for_pr(self) -> None:
        request = ScanRequest(
            event_type="pr",
            target=ScanTarget(repo_url="/tmp"),
            context={"changed_files": ["infra/main.tf", "pnpm-lock.yaml"]},
        )
        selected = Orchestrator().select_plugins(request)
        self.assertIn("sast", selected)
        self.assertIn("sca", selected)
        self.assertIn("iac", selected)

    def test_plugin_selection_for_runtime(self) -> None:
        request = ScanRequest(
            event_type="runtime",
            target=ScanTarget(repo_url="/tmp", runtime_url="http://localhost:3000"),
            context={"internet_exposed": True},
        )
        selected = Orchestrator().select_plugins(request)
        self.assertIn("dast", selected)
        self.assertIn("iast", selected)
        self.assertIn("easm", selected)


class TargetResolutionTests(unittest.TestCase):
    def test_rejects_local_path_when_disallowed(self) -> None:
        orchestrator = Orchestrator()
        request = ScanRequest(event_type="pr", target=ScanTarget(repo_url="."), actor="tester", roles=["developer"])
        with self.assertRaises(ValueError):
            orchestrator._resolve_target_path(request, allow_local_path=False)

    def test_allows_local_path_when_permitted(self) -> None:
        orchestrator = Orchestrator()
        request = ScanRequest(event_type="pr", target=ScanTarget(repo_url="."), actor="tester", roles=["developer"])
        resolved_path, cleanup_dir = orchestrator._resolve_target_path(request, allow_local_path=True)
        self.assertTrue(Path(resolved_path).exists())
        self.assertIsNone(cleanup_dir)

    def test_rejects_nonexistent_path_and_non_url(self) -> None:
        orchestrator = Orchestrator()
        request = ScanRequest(event_type="pr", target=ScanTarget(repo_url="not-a-real-path-or-url"), actor="tester", roles=["developer"])
        with self.assertRaises(ValueError):
            orchestrator._resolve_target_path(request, allow_local_path=True)


class _OkPlugin(SecurityPlugin):
    plugin_type = "sast"
    tool_name = "fake-ok"

    def run(self, request: ScanRequest) -> list[Finding]:
        return [
            Finding(
                plugin_type="sast",
                tool="fake-ok",
                rule_id="fake.rule",
                title="Fake finding",
                severity="LOW",
                confidence="LOW",
                file_path="app.py",
                line=1,
                evidence="evidence",
                remediation="remediation",
            )
        ]


class _FailPlugin(SecurityPlugin):
    plugin_type = "sca"
    tool_name = "fake-fail"

    def run(self, request: ScanRequest) -> list[Finding]:
        raise RuntimeError("simulated plugin failure")


class OrchestratorRunIsolationTests(unittest.TestCase):
    def test_parallel_run_isolates_plugin_failures(self) -> None:
        orchestrator = Orchestrator()
        orchestrator.registry.register(_OkPlugin())
        orchestrator.registry.register(_FailPlugin())
        request = ScanRequest(
            event_type="pr",
            target=ScanTarget(repo_url="."),
            requested_plugins=["sast", "sca"],
            actor="tester",
            roles=["developer"],
        )
        response = orchestrator.run(request, allow_local_path=True)
        statuses = {e["plugin"]: e["status"] for e in response.executed_plugins}
        self.assertEqual(statuses["sast"], "success")
        self.assertEqual(statuses["sca"], "failed")
        self.assertEqual(len(response.unified_risks), 1)

    def test_run_denies_actor_without_scan_permission(self) -> None:
        orchestrator = Orchestrator()
        request = ScanRequest(event_type="pr", target=ScanTarget(repo_url="."), actor="tester", roles=["viewer"])
        with self.assertRaises(PermissionError):
            orchestrator.run(request, allow_local_path=True)


class _FixtureAwareSCAPlugin(SecurityPlugin):
    """Genuinely reads requirements.txt from the resolved target path and
    reports a finding only while the vulnerable pin is still present --
    simulates a real scanner for apply_and_verify_remediation's two
    invocations (before the patch, and again after)."""

    plugin_type = "sca"
    tool_name = "fixture-aware-sca"

    def run(self, request: ScanRequest) -> list[Finding]:
        target_path = Path(str(request.context.get("_resolved_target_path", "")))
        req_file = target_path / "requirements.txt"
        if not req_file.exists() or "flask==1.0.0" not in req_file.read_text(encoding="utf-8"):
            return []
        return [
            Finding(
                plugin_type="sca",
                tool="fixture-aware-sca",
                rule_id="CVE-2024-00000",
                title="Vulnerable flask pin",
                severity="HIGH",
                confidence="HIGH",
                file_path="requirements.txt",
                line=1,
                evidence="flask==1.0.0",
                remediation="Bump flask to a fixed version.",
                tags={"package": "flask", "installed_version": "1.0.0", "fixed_version": "2.3.2"},
            )
        ]


def _sca_risk() -> UnifiedRisk:
    return UnifiedRisk(
        risk_id="RISK-SCA-1",
        title="Vulnerable flask dependency",
        severity="HIGH",
        exploitability_score=6.0,
        exposure_score=5.0,
        business_impact_score=5.0,
        composite_score=6.0,
        business_service="unknown",
        internet_exposed=False,
        correlated_findings=[
            {
                "plugin_type": "sca",
                "tool": "fixture-aware-sca",
                "file_path": "requirements.txt",
                "line": 1,
                "severity": "HIGH",
                "rule_id": "CVE-2024-00000",
                "evidence": "flask==1.0.0",
                "tags": {"package": "flask", "installed_version": "1.0.0", "fixed_version": "2.3.2"},
                "cve_id": "CVE-2024-00000",
            }
        ],
        recommendation="Bump flask to a fixed version.",
    )


def _sca_plan() -> RemediationPlan:
    return RemediationPlan(
        risk_id="RISK-SCA-1",
        action_type="github_pr",
        files_to_change=["requirements.txt"],
        patch_summary="Bump the vulnerable flask dependency to a patched release.",
        validation_steps=["Run tests", "Re-run SCA scan"],
        auto_patch_type="sca_dependency_bump",
    )


class ApplyAndVerifyRemediationTests(unittest.TestCase):
    def _make_fixture_repo(self) -> str:
        repo_dir = tempfile.mkdtemp(prefix="devsec-fixture-")
        (Path(repo_dir) / "requirements.txt").write_text("flask==1.0.0\n", encoding="utf-8")
        return repo_dir

    def test_apply_and_verify_patches_copy_and_leaves_original_untouched(self) -> None:
        repo_dir = self._make_fixture_repo()
        original_snapshot = tempfile.mkdtemp(prefix="devsec-fixture-snapshot-")
        shutil.copytree(repo_dir, original_snapshot, dirs_exist_ok=True)
        try:
            orchestrator = Orchestrator()
            orchestrator.registry = PluginRegistry()
            orchestrator.registry.register(_FixtureAwareSCAPlugin())

            result = orchestrator.apply_and_verify_remediation(
                plan=_sca_plan(),
                risk=_sca_risk(),
                repo_root=repo_dir,
                roles=["appsec_lead"],
                actor="tester",
                apply_in_place=False,
            )

            self.assertTrue(result["patch_applied"])
            self.assertIn("requirements.txt", result["file_diffs"])
            verification = result["verification"]
            self.assertEqual(verification["before_count"], 1)
            self.assertEqual(verification["after_count"], 0)
            self.assertEqual(verification["resolved_rule_ids"], ["CVE-2024-00000"])

            # The single most important safety assertion in this phase: the
            # caller's real repo_root must be byte-identical to before the call.
            comparison = filecmp.dircmp(repo_dir, original_snapshot)
            self.assertEqual(comparison.diff_files, [])
            self.assertEqual(comparison.left_only, [])
            self.assertEqual(comparison.right_only, [])
            self.assertEqual((Path(repo_dir) / "requirements.txt").read_text(encoding="utf-8"), "flask==1.0.0\n")
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)
            shutil.rmtree(original_snapshot, ignore_errors=True)

    def test_apply_in_place_true_mutates_the_real_repo(self) -> None:
        repo_dir = self._make_fixture_repo()
        try:
            orchestrator = Orchestrator()
            orchestrator.registry = PluginRegistry()
            orchestrator.registry.register(_FixtureAwareSCAPlugin())

            result = orchestrator.apply_and_verify_remediation(
                plan=_sca_plan(),
                risk=_sca_risk(),
                repo_root=repo_dir,
                roles=["appsec_lead"],
                actor="tester",
                apply_in_place=True,
            )

            self.assertTrue(result["patch_applied"])
            after = (Path(repo_dir) / "requirements.txt").read_text(encoding="utf-8")
            self.assertIn("flask==2.3.2", after)
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)

    def test_denies_actor_without_remediate_apply_permission(self) -> None:
        repo_dir = self._make_fixture_repo()
        try:
            orchestrator = Orchestrator()
            orchestrator.registry = PluginRegistry()
            orchestrator.registry.register(_FixtureAwareSCAPlugin())
            with self.assertRaises(PermissionError):
                orchestrator.apply_and_verify_remediation(
                    plan=_sca_plan(),
                    risk=_sca_risk(),
                    repo_root=repo_dir,
                    roles=["developer"],
                    actor="tester",
                )
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)

    def test_plan_only_auto_patch_type_none_is_refused(self) -> None:
        repo_dir = self._make_fixture_repo()
        try:
            orchestrator = Orchestrator()
            plan = _sca_plan()
            plan.auto_patch_type = None
            with self.assertRaises(ValueError):
                orchestrator.apply_and_verify_remediation(
                    plan=plan,
                    risk=_sca_risk(),
                    repo_root=repo_dir,
                    roles=["appsec_lead"],
                    actor="tester",
                )
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
