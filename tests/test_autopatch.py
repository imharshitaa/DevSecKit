from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from devsec_platform.autopatch import generate_patch
from devsec_platform.schemas import RemediationPlan, UnifiedRisk


def _risk(correlated_findings: list[dict]) -> UnifiedRisk:
    return UnifiedRisk(
        risk_id="RISK-1",
        title="test risk",
        severity="HIGH",
        exploitability_score=5.0,
        exposure_score=5.0,
        business_impact_score=5.0,
        composite_score=5.0,
        business_service="unknown",
        internet_exposed=False,
        correlated_findings=correlated_findings,
        recommendation="fix it",
    )


def _plan(auto_patch_type: str, files_to_change: list[str]) -> RemediationPlan:
    return RemediationPlan(
        risk_id="RISK-1",
        action_type="github_pr",
        files_to_change=files_to_change,
        patch_summary="Apply an automatically generated security fix for the detected issue.",
        validation_steps=["Run tests"],
        auto_patch_type=auto_patch_type,
    )


class ScaDependencyBumpTests(unittest.TestCase):
    def test_requirements_txt_exact_line_bump(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("flask==1.0.0\nrequests==2.20.0\n", encoding="utf-8")
            finding = {
                "plugin_type": "sca",
                "file_path": "requirements.txt",
                "tags": {"package": "flask", "installed_version": "1.0.0", "fixed_version": "2.3.2"},
            }
            plan = _plan("sca_dependency_bump", ["requirements.txt"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertTrue(result.applied)
            after = (root / "requirements.txt").read_text(encoding="utf-8")
            self.assertIn("flask==2.3.2", after)
            self.assertIn("requests==2.20.0", after)
            self.assertIn("requirements.txt", result.file_diffs)

    def test_package_json_preserves_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg = {"dependencies": {"lodash": "^4.17.15"}, "devDependencies": {}}
            (root / "package.json").write_text(json.dumps(pkg), encoding="utf-8")
            finding = {
                "plugin_type": "sca",
                "file_path": "package.json",
                "tags": {"package": "lodash", "installed_version": "4.17.15", "fixed_version": "4.17.21"},
            }
            plan = _plan("sca_dependency_bump", ["package.json"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertTrue(result.applied)
            after = json.loads((root / "package.json").read_text(encoding="utf-8"))
            self.assertEqual(after["dependencies"]["lodash"], "^4.17.21")

    def test_unsupported_manifest_falls_back_to_plan_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "go.mod").write_text("module example.com/x\n", encoding="utf-8")
            finding = {
                "plugin_type": "sca",
                "file_path": "go.mod",
                "tags": {"package": "golang.org/x/text", "installed_version": "0.3.0", "fixed_version": "0.3.8"},
            }
            plan = _plan("sca_dependency_bump", ["go.mod"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertFalse(result.applied)
            self.assertIn("unsupported", result.reason.lower())


class IacBooleanFlipTests(unittest.TestCase):
    def test_matching_line_is_flipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tf = root / "main.tf"
            tf.write_text('resource "aws_db_instance" "x" {\n  storage_encrypted = false\n}\n', encoding="utf-8")
            finding = {
                "plugin_type": "iac",
                "file_path": "main.tf",
                "line": 2,
                "rule_id": "CKV_AWS_16",
            }
            plan = _plan("iac_boolean_flip", ["main.tf"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertTrue(result.applied)
            self.assertIn("storage_encrypted = true", tf.read_text(encoding="utf-8"))

    def test_non_matching_value_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tf = root / "main.tf"
            tf.write_text('resource "aws_db_instance" "x" {\n  storage_encrypted = true\n}\n', encoding="utf-8")
            finding = {
                "plugin_type": "iac",
                "file_path": "main.tf",
                "line": 2,
                "rule_id": "CKV_AWS_16",
            }
            plan = _plan("iac_boolean_flip", ["main.tf"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertFalse(result.applied)

    def test_unknown_rule_id_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tf = root / "main.tf"
            tf.write_text("x = false\n", encoding="utf-8")
            finding = {"plugin_type": "iac", "file_path": "main.tf", "line": 1, "rule_id": "CKV_UNKNOWN_1"}
            plan = _plan("iac_boolean_flip", ["main.tf"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertFalse(result.applied)
            self.assertIn("no boolean-flip rule", result.reason)


class SecretsEnvSubstitutionTests(unittest.TestCase):
    def test_substitutes_secret_and_creates_env_example(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "app.py"
            src.write_text('API_KEY = "sk-super-secret-value-12345"\n', encoding="utf-8")
            finding = {
                "plugin_type": "secrets",
                "file_path": "app.py",
                "line": 1,
                "evidence": "sk-super-secret-value-12345",
                "rule_id": "generic-api-key",
            }
            plan = _plan("secrets_env_substitution", ["app.py"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertTrue(result.applied)

            after_src = src.read_text(encoding="utf-8")
            self.assertNotIn("sk-super-secret-value-12345", after_src)
            self.assertIn("os.environ[", after_src)

            env_example = root / ".env.example"
            self.assertTrue(env_example.exists())
            env_text = env_example.read_text(encoding="utf-8")
            self.assertNotIn("sk-super-secret-value-12345", env_text)
            self.assertRegex(env_text, r"DEVSEC_SECRET_[0-9A-F]{8}=")

            # The real secret value must never be written anywhere else in the tree.
            for path in root.rglob("*"):
                if path.is_file():
                    self.assertNotIn("sk-super-secret-value-12345", path.read_text(encoding="utf-8"))

    def test_refuses_to_rewrite_real_env_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            env_file.write_text('SECRET=sk-super-secret-value-12345\n', encoding="utf-8")
            finding = {
                "plugin_type": "secrets",
                "file_path": ".env",
                "line": 1,
                "evidence": "sk-super-secret-value-12345",
                "rule_id": "generic-api-key",
            }
            plan = _plan("secrets_env_substitution", [".env"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertFalse(result.applied)
            self.assertIn("refusing to rewrite", result.reason.lower())


class PathEscapeTests(unittest.TestCase):
    def test_path_escaping_repo_root_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            finding = {
                "plugin_type": "sca",
                "file_path": "../outside.txt",
                "tags": {"package": "flask", "installed_version": "1.0.0", "fixed_version": "2.3.2"},
            }
            plan = _plan("sca_dependency_bump", ["../outside.txt"])
            risk = _risk([finding])
            result = generate_patch(plan, risk, str(root))
            self.assertFalse(result.applied)
            self.assertIn("escapes", result.reason.lower())


class PlanOnlyTests(unittest.TestCase):
    def test_none_auto_patch_type_is_plan_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plan = _plan(None, ["app.py"])
            risk = _risk([])
            result = generate_patch(plan, risk, tmp)
            self.assertFalse(result.applied)
            self.assertIn("plan-only", result.reason)


if __name__ == "__main__":
    unittest.main()
